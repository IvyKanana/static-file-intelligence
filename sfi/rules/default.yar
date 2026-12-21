/*
  Static File Intelligence: default rule set.
  Deliberately broad: these rules surface traits worth a closer look, not
  verdicts. Expect false positives on installers and developer tools.
  Each rule's `weight` feeds the overall score.
*/

rule Embedded_PE_Executable
{
    meta:
        description = "A second Windows executable is embedded inside the file"
        weight = 15
    strings:
        $dos = "This program cannot be run in DOS mode"
    condition:
        #dos > 1 or (uint16(0) != 0x5A4D and $dos)
}

rule UPX_Packed
{
    meta:
        description = "Section names or markers left by the UPX packer"
        weight = 10
    strings:
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
        $m = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Process_Injection_APIs
{
    meta:
        description = "API names used together for injecting code into another process"
        weight = 20
    strings:
        $a = "VirtualAllocEx" ascii wide
        $b = "WriteProcessMemory" ascii wide
        $c = "CreateRemoteThread" ascii wide
        $d = "NtUnmapViewOfSection" ascii wide
    condition:
        3 of them
}

rule Downloader_Pattern
{
    meta:
        description = "Download-and-execute API alongside a URL"
        weight = 15
    strings:
        $api1 = "URLDownloadToFile" ascii wide nocase
        $api2 = "InternetOpenUrl" ascii wide nocase
        $url = /https?:\/\/[a-zA-Z0-9.\-]{4,}/ ascii wide
        $exec1 = "WinExec" ascii wide
        $exec2 = "ShellExecute" ascii wide
    condition:
        1 of ($api*) and $url and 1 of ($exec*)
}

rule Autorun_Persistence
{
    meta:
        description = "References a registry autorun key used for persistence"
        weight = 15
    strings:
        $run = "\\CurrentVersion\\Run" ascii wide nocase
    condition:
        $run
}

rule Encoded_PowerShell
{
    meta:
        description = "PowerShell launched with an encoded command"
        weight = 20
    strings:
        $ps = /powershell(\.exe)?[^\r\n]{0,60}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{16,}/ nocase ascii wide
    condition:
        $ps
}
