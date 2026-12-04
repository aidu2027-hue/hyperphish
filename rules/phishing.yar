// Hyper Phishing Detection — YARA rules (team-written).
// Works with yara-python, and with the built-in subset engine (text/hex strings, any/all/N of them, and/or/not).

rule Phish_HTML_Credential_Harvester
{
    meta:
        description = "HTML page that collects a password and sends it away"
        severity = "high"
    strings:
        $p = "type=\"password\"" nocase
        $p2 = "type='password'" nocase
        $s1 = "api.telegram.org/bot" nocase
        $s2 = "discord.com/api/webhooks" nocase
        $s3 = "action=\"http" nocase
        $s4 = ".php\"" nocase
    condition:
        ($p or $p2) and ($s1 or $s2 or $s3 or $s4)
}

rule Phish_Kit_Exfil_Telegram
{
    meta:
        description = "Telegram bot API used to send stolen data"
        severity = "high"
    strings:
        $a = "api.telegram.org/bot" nocase
        $b = "sendMessage" nocase
        $c = "chat_id" nocase
    condition:
        $a and ($b or $c)
}

rule Office_AutoExec_Macro
{
    meta:
        description = "Office macro that runs automatically and starts commands"
        severity = "high"
    strings:
        $a1 = "AutoOpen" nocase
        $a2 = "Document_Open" nocase
        $a3 = "Workbook_Open" nocase
        $x1 = "Shell" nocase
        $x2 = "WScript.Shell" nocase
        $x3 = "powershell" nocase
        $x4 = "URLDownloadToFile" nocase
    condition:
        ($a1 or $a2 or $a3) and ($x1 or $x2 or $x3 or $x4)
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads and runs code"
        severity = "high"
    strings:
        $a = "powershell" nocase
        $b = "DownloadString" nocase
        $c = "Invoke-Expression" nocase
        $d = "IEX" nocase
        $e = "FromBase64String" nocase
        $f = "Net.WebClient" nocase
    condition:
        $a and 2 of them
}

rule JS_Obfuscated_Loader
{
    meta:
        description = "Obfuscated JavaScript loader (eval of decoded text)"
        severity = "medium"
    strings:
        $a = "eval(atob(" nocase
        $b = "eval(unescape(" nocase
        $c = "document.write(unescape(" nocase
        $d = "String.fromCharCode" nocase
    condition:
        any of them
}

rule PDF_Auto_JavaScript
{
    meta:
        description = "PDF that runs JavaScript when opened"
        severity = "high"
    strings:
        $h = { 25 50 44 46 }
        $a = "/OpenAction"
        $j = "/JavaScript"
    condition:
        $h and $a and $j
}

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless test string)"
        severity = "low"
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $e
}
