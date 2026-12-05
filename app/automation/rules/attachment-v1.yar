// Source: EICAR anti-malware test file specification, https://www.eicar.org/download-anti-malware-testfile/
// Match the canonical test file by its SHA-256. No test payload is stored in the repository.
import "hash"

rule EICAR_Test_File_v1 {
    meta:
        source = "https://www.eicar.org/download-anti-malware-testfile/"
        version = 1
    condition:
        filesize == 68 and hash.sha256(0, filesize) == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
}
