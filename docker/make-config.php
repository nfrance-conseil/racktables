<?php
# Write the configuration file of the container (secret.php) from the RT_*
# environment variables, see .env.example. The file is written to a volume on
# the first start and kept afterwards: it can then be edited in place. To make
# a later change of the variables effective, remove the file and restart the
# container, it is written again.
#
# A variable NAME_FILE takes precedence over NAME and holds the path of a file
# containing the value (Docker secrets).

const CONFIG_FILE = '/etc/racktables/secret.php';

function configLog ($message)
{
	fwrite (STDERR, "racktables: {$message}\n");
}

function configFail ($message)
{
	configLog ($message);
	exit (1);
}

function setting ($name, $default = '')
{
	$file = getenv ($name . '_FILE');
	if ($file !== FALSE && $file !== '')
	{
		if (FALSE === $value = @file_get_contents ($file))
			configFail ("cannot read the file named by {$name}_FILE");
		return rtrim ($value, "\r\n");
	}
	$value = getenv ($name);
	return $value === FALSE || $value === '' ? $default : $value;
}

function booleanSetting ($name, $default)
{
	$value = strtolower (setting ($name, $default ? 'yes' : 'no'));
	if (in_array ($value, array ('yes', 'true', '1', 'on'), TRUE))
		return TRUE;
	if (in_array ($value, array ('no', 'false', '0', 'off'), TRUE))
		return FALSE;
	configFail ("{$name}: expected yes or no");
}

function integerSetting ($name)
{
	$value = setting ($name);
	if ($value === '')
		return NULL;
	if (! preg_match ('/^[0-9]+$/', $value))
		configFail ("{$name}: expected a number");
	return (int) $value;
}

// The options of an array setting whose variable is set.
function arraySetting ($map)
{
	$ret = array();
	foreach ($map as $key => $name)
		if ('' !== $value = setting ($name))
			$ret[$key] = $value;
	return $ret;
}

function phpAssignment ($variable, $value)
{
	return "\${$variable} = " . var_export ($value, TRUE) . ";\n";
}

function makeConfig()
{
	$auth_src = setting ('RT_AUTH_SRC', 'database');
	if (! in_array ($auth_src, array ('database', 'ldap', 'httpd', 'saml'), TRUE))
		configFail ('RT_AUTH_SRC: expected database, ldap, httpd or saml');

	$out = "<?php\n# Generated from the RT_* environment variables by docker/make-config.php.\n";
	$out .= "# Remove this file and restart the container to generate it again.\n\n";
	$out .= phpAssignment ('pdo_dsn', sprintf
	(
		'mysql:host=%s;port=%u;dbname=%s',
		setting ('RT_DB_HOST', 'db'),
		setting ('RT_DB_PORT', '3306'),
		setting ('RT_DB_NAME', 'racktables')
	));
	$out .= phpAssignment ('db_username', setting ('RT_DB_USER', 'racktables'));
	if ('' === $db_password = setting ('RT_DB_PASSWORD'))
		configFail ('RT_DB_PASSWORD is not set');
	$out .= phpAssignment ('db_password', $db_password);
	$out .= "\n";
	$out .= phpAssignment ('user_auth_src', $auth_src);
	$out .= phpAssignment ('require_local_account', booleanSetting ('RT_REQUIRE_LOCAL_ACCOUNT', TRUE));
	$out .= phpAssignment ('allow_http_basic_auth', booleanSetting ('RT_ALLOW_HTTP_BASIC_AUTH', FALSE));

	if ($auth_src == 'ldap')
	{
		$ldap = arraySetting (array
		(
			'server' => 'RT_LDAP_SERVER',
			'domain' => 'RT_LDAP_DOMAIN',
			'search_attr' => 'RT_LDAP_SEARCH_ATTR',
			'search_dn' => 'RT_LDAP_SEARCH_DN',
			'search_bind_rdn' => 'RT_LDAP_SEARCH_BIND_RDN',
			'search_bind_password' => 'RT_LDAP_SEARCH_BIND_PASSWORD',
			'displayname_attrs' => 'RT_LDAP_DISPLAYNAME_ATTRS',
			'group_attr' => 'RT_LDAP_GROUP_ATTR',
			'group_filter' => 'RT_LDAP_GROUP_FILTER',
		));
		if (! isset ($ldap['server']))
			configFail ('RT_AUTH_SRC is ldap: set RT_LDAP_SERVER');
		foreach (array
		(
			'use_tls' => 'RT_LDAP_USE_TLS',
			'cache_refresh' => 'RT_LDAP_CACHE_REFRESH',
			'cache_retry' => 'RT_LDAP_CACHE_RETRY',
			'cache_expiry' => 'RT_LDAP_CACHE_EXPIRY',
		) as $key => $name)
			if (NULL !== $value = integerSetting ($name))
				$ldap[$key] = $value;
		$out .= phpAssignment ('LDAP_options', $ldap);
	}

	if ($auth_src == 'saml')
		$out .= phpAssignment ('SAML_options', arraySetting (array
		(
			'simplesamlphp_basedir' => 'RT_SAML_SIMPLESAMLPHP_BASEDIR',
			'sp_profile' => 'RT_SAML_SP_PROFILE',
			'usernameAttribute' => 'RT_SAML_USERNAME_ATTRIBUTE',
			'fullnameAttribute' => 'RT_SAML_FULLNAME_ATTRIBUTE',
			'groupListAttribute' => 'RT_SAML_GROUPLIST_ATTRIBUTE',
		)));

	if ('' !== $banner = setting ('RT_HELPDESK_BANNER'))
		$out .= phpAssignment ('helpdesk_banner', $banner);
	foreach (array ('LOGIN_IDLE_TIMEOUT', 'LOGIN_MAX_LIFETIME') as $constant)
		if (NULL !== $value = integerSetting ("RT_{$constant}"))
			$out .= "define ('{$constant}', {$value});\n";
	return $out;
}

$config = makeConfig();
if (file_exists (CONFIG_FILE))
{
	if (file_get_contents (CONFIG_FILE) !== $config)
		configLog (CONFIG_FILE . ' differs from the RT_* variables and is kept: remove it and restart the container to apply them');
	exit (0);
}
$tmp = CONFIG_FILE . '.new';
$old_umask = umask (0077);
if (FALSE === file_put_contents ($tmp, $config) || ! rename ($tmp, CONFIG_FILE))
	configFail ('cannot write ' . CONFIG_FILE . ' (is a writable volume mounted on ' . dirname (CONFIG_FILE) . '?)');
umask ($old_umask);
configLog ('wrote ' . CONFIG_FILE);
