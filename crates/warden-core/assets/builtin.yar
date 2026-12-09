/*
 * Warden built-in rules.
 *
 * These ship inside the Warden binary so detection works before the first
 * update. They avoid embedding raw malware byte patterns; the file is encoded
 * by build.rs before it is compiled into Warden.
 *
 * meta.severity: "malware" | "pup" | "suspicious"
 */

import "hash"

rule Warden_EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless, used to test scanners)"
        severity = "malware"
    condition:
        filesize < 256 and (
            hash.sha256(0, filesize) == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" or
            hash.sha256(0, filesize) == "8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71" or
            hash.sha256(0, filesize) == "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267"
        )
}

rule Warden_PowerShell_Download_Execute
{
    meta:
        description = "PowerShell that downloads code from the internet and runs it"
        severity = "suspicious"
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $dl5 = "Invoke-RestMethod" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = /\bIEX\s*[\(\$]/ ascii wide nocase
        $ex3 = "[Reflection.Assembly]::Load" ascii wide nocase
    condition:
        filesize < 5MB and any of ($dl*) and any of ($ex*)
}

rule Warden_Script_Dropper
{
    meta:
        description = "Script that downloads a file, saves it to disk and runs it"
        severity = "suspicious"
    strings:
        $http1 = "MSXML2.XMLHTTP" ascii wide nocase
        $http2 = "WinHttp.WinHttpRequest" ascii wide nocase
        $http3 = "MSXML2.ServerXMLHTTP" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $stream = "ADODB.Stream" ascii wide nocase
        $run1 = "WScript.Shell" ascii wide nocase
        $run2 = "Shell.Application" ascii wide nocase
    condition:
        filesize < 5MB and any of ($http*) and $stream and $save and any of ($run*)
}

rule Warden_LOLBin_Download
{
    meta:
        description = "Uses a built-in Windows tool (certutil/bitsadmin/mshta) to download files"
        severity = "suspicious"
    strings:
        $c1 = /certutil(\.exe)?\s+[^\r\n]{0,40}-urlcache[^\r\n]{0,40}https?:\/\// ascii wide nocase
        $c2 = /bitsadmin(\.exe)?\s+[^\r\n]{0,40}\/transfer[^\r\n]{0,80}https?:\/\// ascii wide nocase
        $c3 = /mshta(\.exe)?\s+["']?(https?|javascript|vbscript):/ ascii wide nocase
    condition:
        filesize < 5MB and any of them
}
