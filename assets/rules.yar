rule RansomNoteText {
    strings:
        $a = "your personal files are encrypted"
        $b = "all your files have been encrypted"
        $c = "decrypt your files"
        $d = "readme_decrypt"
    condition:
        any of them
}

rule ShadowCopyDeletion {
    strings:
        $a = "vssadmin delete shadows"
        $b = "wmic shadowcopy delete"
        $c = "bcdedit /set {default} recoveryenabled no"
    condition:
        any of them
}

rule EncodedPowerShell {
    strings:
        $a = "powershell -enc"
        $b = "-encodedcommand"
        $c = "downloadstring"
        $d = "invoke-expression"
    condition:
        any of them
}

rule PackedExecutable {
    strings:
        $a = "upx"
        $b = "aspack"
        $c = "themida"
    condition:
        any of them and pe and entropy > 7.0
}

rule EICARTestFile {
    strings:
        $a = "eicar-standard-antivirus-test-file"
    condition:
        any of them
}
