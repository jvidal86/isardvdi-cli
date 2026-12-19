package sshkey

// Throwaway keys made with ssh-keygen 2026-12-19, and what "ssh-keygen -lf" printed for them.
var vectors = [][2]string{
	{`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICMSyF3m2wqFvAIVfoD+mhwyuzJPhexHbsjpgsefsKn3 test-ed25519`,
		`256 SHA256:kjLh8XbEEbESprrYRljghyvU9ATVhNGuVTB2Ib7cr6k test-ed25519 (ED25519)`},
	{`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCzN6olxQeWVjr77kP5TzJYNTXD3USoVU09SD7X1ZYNf92rBcjTa4HILUdJmhlAMCQ4OnlTDpOfbAre2IEsYLSSY5icSreKvWNN1Z/MocU5KxjmrBusbxpmmM7w8DGsmrTCFXb8OOF8o1d6UXwrUQ7wbVvJe7Awmx4/ExbmJQ/Sj1lYDTrXBGq593Ld4GO6hoJui8DiyaQxs1Q8Ak1QE30igeA/nwI9vtBoPbyeHfa8oKKW93TBNm7PdFB0LVgA+rPcN/PuOtfh5n0FLqyv8xB288aeoSWzXjKkSIywXFzZ46AO17poojTnRuWFUAO2idAJcem+niRnjFbI0ZiSh7Y5 test-rsab2048`,
		`2048 SHA256:TXIc23C9quHmFoiRPLa7dn8PVi0wchcq0UEEtMbXC20 test-rsab2048 (RSA)`},
	{`ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDrEpmzCrL25oVTsf82+mDesVDojp8mIAok1MneuVmWbQBzfMy6vVmBqoVeNtdXjybhxCNwL3P5fb3KJ1u9SR/E= test-ecdsab256`,
		`256 SHA256:5v5FApv/ya5WOTRK1UNrgeuNoQpDDTKH9IAysS5IiLI test-ecdsab256 (ECDSA)`},
	{`ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJukci+7oYyoXXnzUblszrp9w2A7K+KbHLhPs1i2KF6cKg5jqs1Cer4ElXPpYHZfC9Z3zhKq0GzM/15i7+FTRilHcMv/Vp8hq3HzJoOsL/ww03G4X/N0Ew7u0S7ohuHE2Q== test-ecdsab384`,
		`384 SHA256:W3XvRRHH1Uf9dBLmGzwvfn6Q7gvb4vlNDwrn9DLrrY8 test-ecdsab384 (ECDSA)`},
	{`ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAE+cr1bTyqCsH1IFly8BTE3TVOgZjNbv3MWkWv2Mxv8SIdixenuAwONb4g+un8Qgg9lKJCABVMwsg7zZuKYBvPApgBt/SkTnF8n8XLnolgHfRqWqbFFl8Zmgi9GGdUiCQZLqS6B17KnCnrWhLpn4fppRmRdfz7tQdolGILkpcvymZAxuQ== test-ecdsab521`,
		`521 SHA256:EatPR0Jmqx1Ij8iLuUB2rCC5B9x8N/reLpDdY76V6n4 test-ecdsab521 (ECDSA)`},
	{`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGTNVexQJeQ+Q76JzcxufogcpqfFsGqFlapm6g2/2I1X `,
		`256 SHA256:xJs/7Wu/74yxbH0JOuGJp7Zgbcuplp17xHRISn75inU no comment (ED25519)`},
}
