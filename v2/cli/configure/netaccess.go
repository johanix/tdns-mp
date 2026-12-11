/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: network access to the management APIs.
 *
 * configure arranges what a tdns-mpcli needs to reach the daemons over TCP
 * (on another host, only with an internal IP other than loopback, which
 * the public IP reaches):
 *
 *   - the client certificate tdns-mpcli presents, the tool-neutral pair
 *     <certs dir>/client.{crt,key} that tdns-cli and tdns-mpcli share,
 *     made as `client init` makes it when it is not there;
 *   - each daemon's API certificate pin, from the certificate file, for
 *     the CLI config's pins:;
 *   - each daemon's access file (accessfile.go), with that client
 *     commented out: network access stays off until the operator
 *     uncomments it and reloads.
 */
package configure

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// accessClientName is the name the access files give the operator's client.
const accessClientName = "operator"

// accessClientRole is the role the access files give it.
const accessClientRole = "read-write"

// clientCertPaths is the client certificate pair in certsDir: with the
// default certs dir, /etc/tdns/certs/client.{crt,key}, root's pair for
// tdns-cli and tdns-mpcli alike.
func clientCertPaths(certsDir string) (cert, key string) {
	return filepath.Join(certsDir, "client.crt"), filepath.Join(certsDir, "client.key")
}

// EnsureClientCert makes the client certificate pair at certPath and keyPath
// when the certificate is not there, as `tdns-cli client init` does (an
// ECDSA P-256 key, PKCS#8, mode 0600; a self-signed certificate for client
// authentication, valid for ten years, named cn), and returns the pin of the
// pair. An existing pair is never touched: it must be a usable pair, and a
// key without its certificate is refused.
func EnsureClientCert(certPath, keyPath, cn string) (pin string, created bool, err error) {
	present, err := clientPairState(certPath, keyPath)
	if err != nil {
		return "", false, err
	}
	if present {
		p, err := certFilePin(certPath)
		return p, false, err
	}
	for _, d := range []string{filepath.Dir(certPath), filepath.Dir(keyPath)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", false, err
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", false, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		// The pin, not the validity period, is what a daemon trusts.
		NotAfter:    time.Now().AddDate(10, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", false, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", false, err
	}
	// The key first: a certificate without its key would make the next run
	// take the pair as there. Both created exclusively.
	if err := createNewFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return "", false, err
	}
	if err := createNewFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		_ = os.Remove(keyPath) // this call created it
		return "", false, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false, err
	}
	return tdns.SPKISHA256(leaf), true, nil
}

// clientPairState says whether the client certificate pair at certPath and
// keyPath is there, and refuses one configure cannot use or make: a
// certificate whose key is missing or is not its key, a key without its
// certificate. Checked before the preview, so that a run that cannot make or
// use the pair stops before it makes anything.
func clientPairState(certPath, keyPath string) (present bool, err error) {
	if _, err := os.Stat(certPath); err == nil {
		if _, perr := certFilePin(certPath); perr != nil {
			return false, perr
		}
		// The pair, not the certificate alone: a pin whose key is gone
		// would enrol a client that can never connect.
		if _, kerr := tls.LoadX509KeyPair(certPath, keyPath); kerr != nil {
			return false, fmt.Errorf("%s exists, but it and %s are not a usable pair (%v); not touching either: fix the key, or remove both and run configure again",
				certPath, keyPath, kerr)
		}
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if _, err := os.Stat(keyPath); err == nil {
		return false, fmt.Errorf("%s exists without its certificate %s; not overwriting a key: remove it, or put its certificate back, and run configure again", keyPath, certPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return false, nil
}

// createNewFile writes data to path, which must not exist yet. A write that
// fails removes the file it created, and nothing else.
func createNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// certFilePin is the SPKI SHA-256 pin (tdns.SPKISHA256: base64 of the
// digest, the canonical form an access file and the CLI config's pins:
// take) of the first certificate in the PEM file at path.
func certFilePin(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return "", fmt.Errorf("%s holds no certificate", path)
		}
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return "", fmt.Errorf("%s: %w", path, err)
			}
			return tdns.SPKISHA256(c), nil
		}
	}
}

// pendingPinPrefix starts what the preview shows for the pin of a
// certificate configure has not made yet; the files written have the pin
// (Spec.RenderFinal).
const pendingPinPrefix = "(the pin of "

// pinFor is the pin of the certificate at path for a rendering: the pin
// when the file is there; when it is not, an error for the final rendering
// and a stand-in naming the file for the preview.
func pinFor(path string, final bool) (string, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) && !final {
			return pendingPinPrefix + path + ", made on apply)", nil
		}
		return "", fmt.Errorf("the pin of %s: %w", path, err)
	}
	return certFilePin(path)
}
