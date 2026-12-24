package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	metadataService = "http://169.254.169.254"
	// endpoint is the address of an AWS service in a region.
	endpoint = func(service, region string) string { return "https://" + service + "." + region + ".amazonaws.com" }
)

type statusError struct {
	status  int
	message string
}

func (failed *statusError) Error() string { return failed.message }

// content returns the body of the answer to a request that the server accepts.
func content(request *http.Request) ([]byte, error) {
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		answer, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return nil, &statusError{response.StatusCode, fmt.Sprintf("%s %s: %s %s", request.Method, request.URL, response.Status, answer)}
	}
	return io.ReadAll(response.Body)
}

// metadata returns the value of a path of the instance metadata service under a new session token.
func metadata(path string) (string, error) {
	request, err := http.NewRequest(http.MethodPut, metadataService+"/latest/api/token", nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	token, err := content(request)
	if err != nil {
		return "", err
	}
	if request, err = http.NewRequest(http.MethodGet, metadataService+"/latest/meta-data/"+path, nil); err != nil {
		return "", err
	}
	request.Header.Set("X-aws-ec2-metadata-token", string(token))
	value, err := content(request)
	return string(value), err
}

// The instance metadata service holds the instance's tags.
func tag(name string) (string, error) { return metadata("tags/instance/" + name) }

// The keys of a role come with a session token, and those of a user lack one.
type credentials struct {
	AccessKeyId, SecretAccessKey string
	Token                        *string
}

func roleCredentials() (credentials, error) {
	var found credentials
	role, err := metadata("iam/security-credentials/")
	if err != nil {
		return found, err
	}
	answer, err := metadata("iam/security-credentials/" + strings.TrimSpace(role))
	if err != nil {
		return found, err
	}
	err = json.Unmarshal([]byte(answer), &found)
	return found, err
}

func hashed(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// sign gives a request without a query its Signature Version 4 header, which covers the host and every header
// already set. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
func sign(request *http.Request, keys credentials, service, region, payloadHash string, now time.Time) {
	date := now.UTC().Format("20060102T150405Z")
	request.Header.Set("x-amz-date", date)
	if keys.Token != nil {
		request.Header.Set("x-amz-security-token", *keys.Token)
	}
	if service == "s3" {
		request.Header.Set("x-amz-content-sha256", payloadHash)
	}
	headers := map[string]string{"host": request.URL.Host}
	for name, values := range request.Header {
		headers[strings.ToLower(name)] = strings.TrimSpace(strings.Join(values, ","))
	}
	names := slices.Sorted(maps.Keys(headers))
	canonical := request.Method + "\n" + request.URL.EscapedPath() + "\n\n"
	for _, name := range names {
		canonical += name + ":" + headers[name] + "\n"
	}
	signedHeaders := strings.Join(names, ";")
	canonical += "\n" + signedHeaders + "\n" + payloadHash
	scope := date[:8] + "/" + region + "/" + service + "/aws4_request"
	key := []byte("AWS4" + keys.SecretAccessKey)
	for _, part := range []string{date[:8], region, service, "aws4_request", "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hashed([]byte(canonical))} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keys.AccessKeyId+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+hex.EncodeToString(key))
}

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

// call invokes a JSON operation of a service and decodes its answer into result.
func (caller awsCaller) call(service, target string, parameters, result any) error {
	payload, err := json.Marshal(parameters)
	if err != nil {
		return err
	}
	keys, err := roleCredentials()
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, endpoint(service, caller.region)+"/", strings.NewReader(string(payload)))
	if err != nil {
		return err
	}
	request.Header.Set("content-type", "application/x-amz-json-1.1")
	request.Header.Set("x-amz-target", target)
	sign(request, keys, service, caller.region, hashed(payload), time.Now())
	answer, err := content(request)
	if err != nil || result == nil {
		return err
	}
	return json.Unmarshal(answer, result)
}

// object returns a signed request for an object of the bucket. size and payloadHash describe what it uploads.
func (caller awsCaller) object(method, bucket, key string, upload io.Reader, size int64, payloadHash string) (*http.Request, error) {
	keys, err := roleCredentials()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(method, endpoint("s3", caller.region)+"/"+bucket+"/"+key, upload)
	if err != nil {
		return nil, err
	}
	request.ContentLength = size
	sign(request, keys, "s3", caller.region, payloadHash, time.Now())
	return request, nil
}

func (caller awsCaller) put(bucket, key string, uploaded []byte) error {
	request, err := caller.object(http.MethodPut, bucket, key, strings.NewReader(string(uploaded)), int64(len(uploaded)), hashed(uploaded))
	if err != nil {
		return err
	}
	_, err = content(request)
	return err
}

// The request names version 2016-11-15 of the API, and result takes the XML of the answer.
func (caller awsCaller) ec2Query(result any, action string, parameters ...string) error {
	form := url.Values{"Action": {action}, "Version": {"2016-11-15"}}
	for i := 0; i < len(parameters); i += 2 {
		form.Set(parameters[i], parameters[i+1])
	}
	keys, err := roleCredentials()
	if err != nil {
		return err
	}
	payload := form.Encode()
	request, err := http.NewRequest(http.MethodPost, endpoint("ec2", caller.region)+"/", strings.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("content-type", "application/x-www-form-urlencoded")
	sign(request, keys, "ec2", caller.region, hashed([]byte(payload)), time.Now())
	answer, err := content(request)
	if err != nil || result == nil {
		return err
	}
	return xml.Unmarshal(answer, result)
}

// putFile uploads the file to a bucket that keeps versions and returns the new version's ID.
func (caller awsCaller) putFile(bucket, key, file string, size int64) (string, error) {
	opened, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer opened.Close()
	sum := sha256.New()
	_, err = io.Copy(sum, opened)
	if err == nil {
		_, err = opened.Seek(0, io.SeekStart)
	}
	if err != nil {
		return "", err
	}
	request, err := caller.object(http.MethodPut, bucket, key, opened, size, hex.EncodeToString(sum.Sum(nil)))
	if err != nil {
		return "", err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the upload of %s to %s failed: %s", key, bucket, response.Status)
	}
	version := response.Header.Get("x-amz-version-id")
	if version == "" {
		return "", errors.New("the bucket " + bucket + " keeps no versions")
	}
	return version, nil
}

// exists reports whether the bucket holds the object. A role without s3:ListBucket gets 403 for an absent one.
func (caller awsCaller) exists(bucket, key string) (bool, error) {
	request, err := caller.object(http.MethodGet, bucket, key, nil, 0, hashed(nil))
	if err != nil {
		return false, err
	}
	_, err = content(request)
	var failed *statusError
	if errors.As(err, &failed) && (failed.status == http.StatusNotFound || failed.status == http.StatusForbidden) {
		return false, nil
	}
	return err == nil, err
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
