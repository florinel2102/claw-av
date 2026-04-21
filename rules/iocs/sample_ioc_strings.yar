rule Iocs_Sample_CommandAndControl_String
{
    meta:
        author = "claw"
        category = "iocs"
        severity = "high"
        score = "50"

    strings:
        $c2 = "panel.example.invalid" ascii
        $mutex = "Global\\\\ClawSampleMutex" ascii wide

    condition:
        any of them
}
