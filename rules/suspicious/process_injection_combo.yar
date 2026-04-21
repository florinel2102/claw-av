rule Suspicious_ProcessInjection_Combo
{
    meta:
        author = "claw"
        category = "suspicious"
        severity = "high"
        score = "40"

    strings:
        $a = "WriteProcessMemory" ascii wide
        $b = "CreateRemoteThread" ascii wide
        $c = "OpenProcess" ascii wide

    condition:
        all of them
}
