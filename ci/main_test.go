package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPerformRefusesACommitTagThatIsNoCommit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/token"), strings.HasSuffix(request.URL.Path, "/runs/r/check/booted"):
		case strings.HasSuffix(request.URL.Path, "/tags/instance/Commit"):
			writer.Write([]byte("--orphan"))
		case strings.HasSuffix(request.URL.Path, "/iam/security-credentials/"):
			writer.Write([]byte("role"))
		case strings.HasSuffix(request.URL.Path, "/role"):
			writer.Write([]byte(`{"AccessKeyId": "a", "SecretAccessKey": "s", "Token": "t"}`))
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	savedMetadata, savedEndpoint := metadataService, endpoint
	defer func() { metadataService, endpoint = savedMetadata, savedEndpoint }()
	metadataService, endpoint = server.URL, func(string, string) string { return server.URL }
	err := perform(runTags{phase: "check", runID: "r", bucket: "b"})
	if err == nil || err.Error() != `the Commit tag holds "--orphan"` {
		t.Errorf("perform returned %v", err)
	}
}

// The request, keys, and signature are the GET Object example of
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
func TestSignMatchesAWSsExample(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Range", "bytes=0-9")
	keys := credentials{AccessKeyId: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	sign(request, keys, "s3", "us-east-1", hashed(nil), time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	if header := request.Header.Get("Authorization"); !strings.HasSuffix(header, "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") {
		t.Errorf("sign set %q", header)
	}
}

func TestWriteBlobKeepsEveryFileInTheDirectory(t *testing.T) {
	directory, outside := t.TempDir(), t.TempDir()
	for _, name := range []string{"../escaped", "/escaped", "a//b"} {
		if err := writeBlob(directory, name, "100644", []byte("x")); err == nil {
			t.Errorf("writeBlob wrote %q", name)
		}
	}
	if err := writeBlob(directory, "link", "120000", []byte(outside)); err != nil {
		t.Fatal(err)
	}
	if err := writeBlob(directory, "link/escaped", "100644", []byte("x")); err == nil {
		t.Error("writeBlob wrote through a link that leads outside")
	}
	if err := writeBlob(directory, "commands/run", "100755", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if information, err := os.Stat(directory + "/commands/run"); err != nil || information.Mode()&0o111 == 0 {
		t.Errorf("the executable file has the mode %v %v", information.Mode(), err)
	}
}

func TestBlankDiskPassesOverAPartitionedDisk(t *testing.T) {
	sys := t.TempDir()
	for disk, sectors := range map[string]string{"nvme0n1": "16777216\n", "nvme1n1": "83886080\n", "nvme2n1": "16777216\n"} {
		if err := os.MkdirAll(sys+"/block/"+disk, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sys+"/block/"+disk+"/size", []byte(sectors), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(sys+"/block/nvme0n1/nvme0n1p1", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys+"/block/nvme0n1/nvme0n1p1/partition", []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for size, expected := range map[int64]string{8: "/dev/nvme2n1", 40: "/dev/nvme1n1"} {
		if found, err := blankDisk(sys, size); err != nil || found != expected {
			t.Errorf("blankDisk of %d GiB returned %q %v", size, found, err)
		}
	}
	if found, err := blankDisk(sys, 30); err == nil {
		t.Errorf("blankDisk of 30 GiB returned %q", found)
	}
}

func TestCheckVersion(t *testing.T) {
	makefile := func(sublevel, extra string) string {
		return "# SPDX\nVERSION = 7\nPATCHLEVEL = 3\nSUBLEVEL = " + sublevel + "\nEXTRAVERSION =" + extra + "\nNAME = x\n"
	}
	for _, test := range []struct {
		makefile, release string
		fails             bool
	}{
		{makefile("11", ""), "7.3.11", false},
		{makefile("0", ""), "7.3", false},
		{makefile("10", ""), "7.3.11", true},
		{makefile("11", " -rc1"), "7.3.11", true},
	} {
		if err := checkVersion(test.makefile, test.release); (err != nil) != test.fails {
			t.Errorf("%s: %v", test.release, err)
		}
	}
}

func TestCheckFragment(t *testing.T) {
	configuration := "CONFIG_CFI=y\n# CONFIG_RUST is not set\nCONFIG_LSM=\"landlock,yama\"\n"
	if err := checkFragment(configuration, "# A comment.\nCONFIG_CFI=y\n# CONFIG_RUST is not set\n# CONFIG_ABSENT is not set\n"); err != nil {
		t.Error(err)
	}
	for _, fragment := range []string{"CONFIG_PCI=y\n", "CONFIG_CFI=m\n", "# CONFIG_CFI is not set\n", "CONFIG_LSM=\"landlock\"\n"} {
		if err := checkFragment(configuration, fragment); err == nil {
			t.Errorf("checkFragment accepted %q", fragment)
		}
	}
}

func TestCheckStatusRefusesRevokedAndExpiredKeys(t *testing.T) {
	const prefix = "[GNUPG:] NEWSIG\n[GNUPG:] "
	valid := func(signed string) string {
		return "\n[GNUPG:] VALIDSIG AAAA 2020-01-01 " + signed + " 0 4 0 22 8 00 BBBB\n"
	}
	expiry := expiries("pub:e:255:22:X:1:200:::::\nfpr:::::::::BBBB:\n")
	for status, passes := range map[string]bool{
		prefix + "GOODSIG X a" + valid("300"):   true,
		prefix + "EXPKEYSIG X a" + valid("100"): true,
		prefix + "EXPKEYSIG X a" + valid("200"): false,
		prefix + "REVKEYSIG X a" + valid("100"): false,
		prefix + "EXPSIG X a" + valid("100"):    false,
		"[GNUPG:] NEWSIG\n":                     false,
	} {
		if err := checkStatus(status, expiry); (err == nil) != passes {
			t.Errorf("%q: %v", status, err)
		}
	}
}

// The fake fsck.erofs records its command line.
func TestPullBuilderExtractsOnlyASignedImage(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := hashed([]byte("image"))
	for name, test := range map[string]struct {
		statementName, image string
		signed, extracted    bool
	}{
		"signed":         {statementName: "source-builder", image: "image", signed: true, extracted: true},
		"unsigned":       {statementName: "source-builder", image: "image"},
		"other image":    {statementName: "source-builder", image: "other", signed: true},
		"other's builds": {statementName: "other", image: "image", signed: true},
	} {
		t.Run(name, func(t *testing.T) {
			statement := []byte(`{"name":"` + test.statementName + `","sha256":"` + digest + `"}`)
			signedBytes := statement
			if !test.signed {
				signedBytes = []byte("other")
			}
			sum := sha256.Sum256(signedBytes)
			signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case strings.HasSuffix(request.Header.Get("x-amz-target"), ".GetPublicKey"):
					json.NewEncoder(writer).Encode(map[string][]byte{"PublicKey": public})
				case strings.HasSuffix(request.URL.Path, "/identity-credentials/ec2/info"):
					writer.Write([]byte(`{"AccountId": "123456789012"}`))
				case strings.HasSuffix(request.URL.Path, "/iam/security-credentials/"):
					writer.Write([]byte("role"))
				case strings.HasSuffix(request.URL.Path, "/role"):
					writer.Write([]byte(`{"AccessKeyId": "a", "SecretAccessKey": "s", "Token": "t"}`))
				case request.URL.Path == "/sealed-go-linux-builder-123456789012/source-builder/latest":
					json.NewEncoder(writer).Encode(map[string][]byte{"statement": statement, "signature": signature})
				case request.URL.Path == "/sealed-go-linux-builder-123456789012/source-builder/"+digest:
					writer.Write([]byte(test.image))
				}
			}))
			defer server.Close()
			savedMetadata, savedEndpoint := metadataService, endpoint
			defer func() { metadataService, endpoint = savedMetadata, savedEndpoint }()
			metadataService, endpoint = server.URL, func(string, string) string { return server.URL }

			tree, work, programs := t.TempDir(), t.TempDir(), t.TempDir()
			log := programs + "/log"
			if err := os.WriteFile(programs+"/fsck.erofs", []byte("#!/bin/sh\necho \"$*\" > "+log+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", programs)
			pulled := awsCaller{}.pullBuilder(tree, work)
			printed, _ := os.ReadFile(log)
			if (pulled == nil) != test.extracted || strings.HasPrefix(string(printed), "--extract="+tree+" ") != test.extracted {
				t.Errorf("returned %v after %q", pulled, printed)
			}
		})
	}
}
