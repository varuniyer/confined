package main

import (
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
