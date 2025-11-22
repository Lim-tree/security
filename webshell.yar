rule WebShell_Detection{
	meta:
		description="Detects common web shell patterns"
		author="user"
		date="2025-11-22"
	strings:
		$php_shell1 = "eval(" nocase 
		$php_shell2 = "system(" nocase 
		$php_shell3 = "exec(" nocase 
		$php_shell4 = "passthru(" nocase
		$generic_shell = "cmd=" nocase
		$obfuscated = "base64_decode(" nocase
	condition:
		any of ($php_shell*) or $generic_shell or $obfuscated
}
