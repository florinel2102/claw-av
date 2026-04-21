rule Packers_UPX_Sections
{
    meta:
        author = "claw"
        category = "packers"
        severity = "medium"
        score = "30"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $stub = "UPX!" ascii

    condition:
        2 of them
}
