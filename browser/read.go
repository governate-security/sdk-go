// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package browser

import (
	"bytes"
	"errors"

	"github.com/governate-security/sdk-go/device"
	"github.com/governate-security/sdk-go/gvf"
)

// Read decrypts a .gvf in the browser that holds the device the installation
// released its key to. The installation's signature on the header is checked
// first, and the file key is unwrapped and used here only: it never reaches
// the page.
func Read(d *device.Device, fileID string, wrappedKey, signingKey, protected []byte) ([]byte, error) {
	file, err := gvf.Open(bytes.NewReader(protected))
	if err != nil {
		return nil, err
	}
	if file.Header.FileID != fileID {
		return nil, errors.New("this is not the file the key was released for")
	}
	if err := file.Verify(signingKey); err != nil {
		return nil, err
	}
	fileKey, err := d.OpenFileKey(fileID, wrappedKey)
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	if err := file.Decrypt(&plain, fileKey); err != nil {
		return nil, err
	}
	return plain.Bytes(), nil
}
