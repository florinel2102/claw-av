rule Generic_LoadLibrary_DynamicPayload
{
    meta:
        author = "claw"
        category = "generic"
        severity = "medium"
        score = "25"

    strings:
        $api1 = "LoadLibraryA" ascii wide
        $api2 = "GetProcAddress" ascii wide

    condition:
        1 of ($api*)
}
