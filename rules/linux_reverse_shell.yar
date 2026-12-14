rule Linux_Script_Reverse_Shell
{
    meta:
        description = "Shell script that opens an interactive shell over /dev/tcp or /dev/udp"
    strings:
        $redirect = /(ba)?sh\s+-i\s+[0-9]*[<>]&?\s*\/dev\/(tcp|udp)\/[A-Za-z0-9.\-]+\/[0-9]{1,5}/
    condition:
        // Only scripts (shebang at offset 0), to avoid flagging documentation
        // and security write-ups that merely mention the technique.
        uint16(0) == 0x2123 and filesize < 256KB and $redirect
}
