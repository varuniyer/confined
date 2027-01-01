package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"signed-go-build/digest"
)

// answerWith has the handler answer the requests to AWS and to the instance metadata service during a test.
func answerWith(t *testing.T, handler http.HandlerFunc) {
	saved := httpClient
	t.Cleanup(func() { httpClient = saved })
	httpClient = &http.Client{Transport: handlerTransport(handler)}
}

type handlerTransport http.HandlerFunc

func (handler handlerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	return recorder.Result(), nil
}

// answerMetadata answers a request to the instance metadata service for a session token, the role's keys, or a
// path of values, and reports whether the request was one.
func answerMetadata(writer http.ResponseWriter, request *http.Request, values map[string]string) bool {
	if request.URL.Host != "169.254.169.254" {
		return false
	}
	value, ok := map[string]string{
		"/latest/api/token": "token", "/latest/meta-data/iam/security-credentials/": "role",
		"/latest/meta-data/iam/security-credentials/role": `{"AccessKeyId": "a", "SecretAccessKey": "s", "Token": "t"}`,
	}[request.URL.Path]
	if !ok {
		value, ok = values[strings.TrimPrefix(request.URL.Path, "/latest/meta-data/")]
	}
	if !ok {
		writer.WriteHeader(http.StatusNotFound)
	}
	writer.Write([]byte(value))
	return true
}

func TestPerformRefusesACommitTagThatIsNoCommit(t *testing.T) {
	answerWith(t, func(writer http.ResponseWriter, request *http.Request) {
		if !answerMetadata(writer, request, map[string]string{"tags/instance/Commit": "--orphan"}) &&
			(request.Method != http.MethodPut || request.URL.String() != "https://b.s3.us-east-2.amazonaws.com/runs/r/check/booted") {
			writer.WriteHeader(http.StatusNotFound)
		}
	})
	err := perform(runTags{caller: awsCaller{"us-east-2"}, phase: "check", runID: "r", bucket: "b"})
	if err == nil || err.Error() != `the Commit tag holds "--orphan"` {
		t.Errorf("perform returned %v", err)
	}
}

func TestTheStatusPhaseRecordsAFailureUnderTheGitHubAppsToken(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	for _, holdsApp := range []bool{true, false} {
		var posted, authorization string
		answerWith(t, func(writer http.ResponseWriter, request *http.Request) {
			line := request.Method + " " + request.URL.String()
			switch {
			case answerMetadata(writer, request, map[string]string{"tags/instance/Commit": commit, "tags/instance/GitHubRepository": "o/r"}):
			case line == "PUT https://b.s3.us-east-2.amazonaws.com/runs/r/status/booted":
			case request.Header.Get("X-Amz-Target") == "AmazonSSM.GetParameters":
				writer.Write([]byte(map[bool]string{true: `{"Parameters": [{"Value": "client"}]}`, false: `{"Parameters": []}`}[holdsApp]))
			case request.Header.Get("X-Amz-Target") == "TrentService.Sign":
				writer.Write([]byte(`{"Signature": "c2lnbmF0dXJl"}`))
			case line == "GET https://api.github.com/repos/o/r/installation":
				writer.Write([]byte(`{"id": 7}`))
			case line == "POST https://api.github.com/app/installations/7/access_tokens":
				if body, _ := io.ReadAll(request.Body); string(body) != `{"permissions":{"statuses":"write"},"repositories":["r"]}` {
					t.Errorf("The run asked GitHub for a token with %s.", body)
				}
				writer.WriteHeader(http.StatusCreated)
				writer.Write([]byte(`{"token": "secret"}`))
			case line == "POST https://api.github.com/repos/o/r/statuses/"+commit:
				body, _ := io.ReadAll(request.Body)
				posted, authorization = string(body), request.Header.Get("Authorization")
				writer.WriteHeader(http.StatusCreated)
			default:
				t.Errorf("The run sent %s.", line)
				writer.WriteHeader(http.StatusNotFound)
			}
		})
		if err := perform(runTags{caller: awsCaller{"us-east-2"}, phase: "status", runID: "r", bucket: "b"}); err != nil {
			t.Fatal(err)
		}
		want := `{"context":"CI","description":"The run r failed. The stack's log bucket holds its logs.","state":"failure"}`
		if holdsApp && (posted != want || authorization != "Bearer secret") {
			t.Errorf("The run posted %s under %q.", posted, authorization)
		}
		if !holdsApp && posted != "" {
			t.Errorf("A run without an App posted %s.", posted)
		}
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
	imageSHA256 := digest.Of([]byte("image"))
	for name, test := range map[string]struct {
		statementName, sha256, image string
		signed, fetched, extracted   bool
	}{
		"signed":                     {statementName: "source-builder", sha256: imageSHA256, image: "image", signed: true, fetched: true, extracted: true},
		"unsigned":                   {statementName: "source-builder", sha256: imageSHA256, image: "image"},
		"other image":                {statementName: "source-builder", sha256: imageSHA256, image: "other", signed: true, fetched: true},
		"other's builds":             {statementName: "other", sha256: imageSHA256, image: "image", signed: true},
		"digest outside the pattern": {statementName: "source-builder", sha256: strings.ToUpper(imageSHA256), image: "image", signed: true},
	} {
		t.Run(name, func(t *testing.T) {
			statement := []byte(`{"name":"` + test.statementName + `","sha256":"` + test.sha256 + `"}`)
			signedBytes := statement
			if !test.signed {
				signedBytes = []byte("other")
			}
			sum := sha256.Sum256(signedBytes)
			signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			fetched := false
			answerWith(t, func(writer http.ResponseWriter, request *http.Request) {
				const bucket = "sealed-go-linux-builder-123456789012.s3.us-east-2.amazonaws.com"
				switch {
				case answerMetadata(writer, request, map[string]string{"identity-credentials/ec2/info": `{"AccountId": "123456789012"}`}):
				case request.URL.Host == "kms.us-east-2.amazonaws.com" && request.Header.Get("x-amz-target") == "TrentService.GetPublicKey":
					if sent, _ := io.ReadAll(request.Body); string(sent) != `{"KeyId":"alias/sealed-go-linux-builder"}` {
						t.Errorf("the request for the key holds %s", sent)
					}
					json.NewEncoder(writer).Encode(map[string][]byte{"PublicKey": public})
				case request.URL.Host == bucket && request.URL.Path == "/source-builder/latest":
					json.NewEncoder(writer).Encode(map[string][]byte{"statement": statement, "signature": signature})
				case request.URL.Host == bucket:
					fetched = true
					writer.Write([]byte(test.image))
				default:
					writer.WriteHeader(http.StatusNotFound)
				}
			})

			tree, work, programs := t.TempDir(), t.TempDir(), t.TempDir()
			log := programs + "/log"
			if err := os.WriteFile(programs+"/fsck.erofs", []byte("#!/bin/sh\necho \"$*\" > "+log+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", programs)
			pulled := awsCaller{"us-east-2"}.pullBuilder(tree, work)
			printed, _ := os.ReadFile(log)
			if (pulled == nil) != test.extracted || strings.HasPrefix(string(printed), "--extract="+tree+" ") != test.extracted || fetched != test.fetched {
				t.Errorf("returned %v after %q, with the image fetched: %v", pulled, printed, fetched)
			}
			if left, err := os.ReadDir(work); err != nil || len(left) != 0 {
				t.Errorf("the work directory holds %v %v", left, err)
			}
		})
	}
}
