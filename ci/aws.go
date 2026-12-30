package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"

	"signed-go-build/aws"
	"signed-go-build/digest"
)

// httpClient sends the requests to AWS and to the instance metadata service, and a test replaces it.
var httpClient = http.DefaultClient

// content returns the body of the answer to a request that the server accepts.
func content(request *http.Request) ([]byte, error) {
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		answer, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return nil, fmt.Errorf("%s %s: %s %s", request.Method, request.URL, response.Status, answer)
	}
	return io.ReadAll(response.Body)
}

// metadata returns the value of a path of the instance metadata service under a new session token.
func metadata(path string) (string, error) {
	read, err := aws.OpenMetadata(httpClient)
	if err != nil {
		return "", err
	}
	return read("meta-data/" + path)
}

// The instance metadata service holds the instance's tags.
func tag(name string) (string, error) { return metadata("tags/instance/" + name) }

// download writes the body of the address to the file.
func download(address, file string) error {
	request, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	body, err := content(request)
	if err != nil {
		return err
	}
	return os.WriteFile(file, body, 0o644)
}

// An awsCaller calls AWS in one region as the instance's role.
type awsCaller struct{ region string }

// client reads the role's keys at each call, because the instance metadata service replaces them while the instance runs.
func (caller awsCaller) client() (aws.Client, error) {
	keys, err := aws.LoadCredentials(httpClient)
	return aws.Client{Region: caller.region, Credentials: keys, HTTPClient: httpClient}, err
}

// call invokes a JSON operation of a service and decodes its answer into result.
func (caller awsCaller) call(service, target string, parameters, result any) error {
	client, err := caller.client()
	if err != nil {
		return err
	}
	return client.Call(service, target, parameters, result)
}

func (caller awsCaller) put(bucket, key string, uploaded []byte) error {
	client, err := caller.client()
	if err != nil {
		return err
	}
	return client.PutObject(bucket, key, bytes.NewReader(uploaded), int64(len(uploaded)), digest.Of(uploaded), false)
}

// result takes the XML of the answer to an action of EC2, whose parameters are names and values in turn.
func (caller awsCaller) ec2Query(result any, action string, parameters ...string) error {
	client, err := caller.client()
	if err != nil {
		return err
	}
	return client.CallEC2(action, result, parameters...)
}

// checkout writes the files of the commit under directory, from CodeCommit's API.
func (caller awsCaller) checkout(repository, commit, directory string) error {
	parameters := map[string]any{"repositoryName": repository, "afterCommitSpecifier": commit}
	for {
		var page struct {
			Differences []struct {
				AfterBlob struct {
					BlobId, Path, Mode string
				} `json:"afterBlob"`
			} `json:"differences"`
			NextToken string
		}
		if err := caller.call("codecommit", "CodeCommit_20150413.GetDifferences", parameters, &page); err != nil {
			return err
		}
		for _, changed := range page.Differences {
			var blob struct {
				Content string `json:"content"`
			}
			if err := caller.call("codecommit", "CodeCommit_20150413.GetBlob", map[string]any{"repositoryName": repository, "blobId": changed.AfterBlob.BlobId}, &blob); err != nil {
				return err
			}
			decoded, err := base64.StdEncoding.DecodeString(blob.Content)
			if err != nil {
				return err
			}
			if err := writeBlob(directory, changed.AfterBlob.Path, changed.AfterBlob.Mode, decoded); err != nil {
				return err
			}
		}
		if page.NextToken == "" {
			return nil
		}
		// GetDifferences names the member NextToken, with a capital N, unlike its other members.
		parameters["NextToken"] = page.NextToken
	}
}

// writeBlob writes a file of a commit with its git mode. It refuses a path that leaves the directory.
func writeBlob(directory, name, mode string, data []byte) error {
	if !filepath.IsLocal(name) || path.Clean(name) != name {
		return fmt.Errorf("the commit names the path %q", name)
	}
	bits, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return err
	}
	// os.Root keeps a symbolic link of the commit from leading a later file outside the directory.
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	if bits&0o170000 == 0o120000 {
		return root.Symlink(string(data), name)
	}
	return root.WriteFile(name, data, os.FileMode(bits&0o777))
}
