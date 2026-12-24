package main

import (
	"archive/tar"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// builderKey is the release bucket's object that holds the newest builder, whose earlier versions the bucket expires.
const builderKey = "builder.tar"

// chunkSize is the unit in which a reader of a release downloads and verifies a file.
const chunkSize = 4 << 20

type releaseFile struct {
	Size   int64    `json:"size"`
	Chunks []string `json:"chunk_sha256"`
}

// manifest describes a release of the builder, the tree of the CI image as a tar archive.
type manifest struct {
	Release uint64      `json:"release"`
	Commit  string      `json:"commit"`
	Version string      `json:"version"`
	Builder releaseFile `json:"builder"`
}

func describe(file string) (releaseFile, error) {
	var described releaseFile
	opened, err := os.Open(file)
	if err != nil {
		return described, err
	}
	defer opened.Close()
	chunk := make([]byte, chunkSize)
	for {
		read, err := io.ReadFull(opened, chunk)
		if read > 0 {
			digest := sha256.Sum256(chunk[:read])
			described.Size += int64(read)
			described.Chunks = append(described.Chunks, hex.EncodeToString(digest[:]))
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return described, nil
		}
		if err != nil {
			return described, err
		}
	}
}

// archive writes the tree as a tar archive whose entries belong to user 0 and group 0, apart from what docs/ci.md
// states that the builder leaves out.
func archive(tree, file string) error {
	created, err := os.Create(file)
	if err != nil {
		return err
	}
	defer created.Close()
	writer := tar.NewWriter(created)
	// linked gives the first name seen of each file that has several names, by device and inode.
	linked := map[[2]uint64]string{}
	err = filepath.WalkDir(tree, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == tree {
			return err
		}
		relative, err := filepath.Rel(tree, path)
		if err != nil {
			return err
		}
		if relative == "usr/local/go" {
			return filepath.SkipDir
		}
		if relative == "etc/resolv.conf" {
			return nil
		}
		information, err := entry.Info()
		if err != nil {
			return err
		}
		link := ""
		if information.Mode()&os.ModeSymlink != 0 {
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		}
		header, err := tar.FileInfoHeader(information, link)
		if err != nil {
			return err
		}
		header.Name = relative
		if status, ok := information.Sys().(*syscall.Stat_t); ok && !entry.IsDir() && status.Nlink > 1 {
			identity := [2]uint64{uint64(status.Dev), status.Ino}
			if first, seen := linked[identity]; seen {
				header.Typeflag, header.Linkname, header.Size = tar.TypeLink, first, 0
				return writer.WriteHeader(header)
			}
			linked[identity] = relative
		}
		if entry.IsDir() {
			header.Name += "/"
		}
		header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
		if err := writer.WriteHeader(header); err != nil {
			return err
		}
		if !information.Mode().IsRegular() {
			return nil
		}
		opened, err := os.Open(path)
		if err != nil {
			return err
		}
		defer opened.Close()
		_, err = io.Copy(writer, opened)
		return err
	})
	return errors.Join(err, writer.Close(), created.Close())
}

// latestObject returns the release bucket's latest object for the signed manifest, in the form that docs/ci.md
// describes, once the signature verifies under the key's public half.
func latestObject(publicKey, signature []byte, digest [sha256.Size]byte, signed []byte) ([]byte, error) {
	parsed, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(key, digest[:], signature) {
		return nil, errors.New("the manifest's signature fails to verify")
	}
	return []byte(base64.StdEncoding.EncodeToString(signature) + "\n" + string(signed)), nil
}

// publishBuilder uploads the tree's archive and then replaces latest, whose manifest names the upload's version
// and which the KMS key signs.
func (caller awsCaller) publishBuilder(bucket, keyID, commit, tree, work string, releaseNumber uint64) error {
	file := filepath.Join(work, builderKey)
	if err := archive(tree, file); err != nil {
		return err
	}
	described, err := describe(file)
	if err != nil {
		return err
	}
	version, err := caller.putFile(bucket, builderKey, file, described.Size)
	if err != nil {
		return err
	}
	signed, err := json.Marshal(manifest{releaseNumber, commit, version, described})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(signed)
	var signature struct{ Signature []byte }
	if err := caller.call("kms", "TrentService.Sign", map[string]any{"KeyId": keyID, "Message": digest[:], "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_256"}, &signature); err != nil {
		return err
	}
	var public struct{ PublicKey []byte }
	if err := caller.call("kms", "TrentService.GetPublicKey", map[string]any{"KeyId": keyID}, &public); err != nil {
		return err
	}
	latest, err := latestObject(public.PublicKey, signature.Signature, digest, signed)
	if err != nil {
		return err
	}
	return caller.put(bucket, "latest", latest)
}
