// Advisory only. Restrict matches to running executables with multiple related markers.
rule Ocula_Mining_Client {
  strings:
    $a = "stratum+tcp://" nocase
    $b = "stratum+ssl://" nocase
    $c = "mining.subscribe"
    $d = "mining.authorize"
    $e = "RandomX" nocase
    $f = "XMRig" nocase
  condition:
    1 of ($a,$b) and (all of ($c,$d) or all of ($e,$f))
}
rule Ocula_Ransom_Note {
  strings:
    $a = "your files have been encrypted" nocase
    $b = "your network has been encrypted" nocase
    $c = "decrypt your files" nocase
    $d = "bitcoin" nocase
    $e = ".onion" nocase
  condition:
    1 of ($a,$b) and $c and 1 of ($d,$e)
}
