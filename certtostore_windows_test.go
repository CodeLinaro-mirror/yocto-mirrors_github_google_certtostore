// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certtostore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestGetPropertyStr(t *testing.T) {
	origGetProp := fnGetProperty
	t.Cleanup(func() { fnGetProperty = origGetProp })
	err1 := errors.New("test error")
	tests := []struct {
		desc    string
		out     []byte
		err     error
		want    string
		wantErr error
	}{
		{"with replacements",
			[]byte{104, 0, 101, 108, 0, 108, 111},
			nil,
			"hello",
			nil,
		},
		{"without replacements",
			[]byte{104, 101, 108, 108, 111},
			nil,
			"hello",
			nil,
		},
		{"error",
			[]byte{104, 0, 101, 108, 0, 108, 111},
			err1,
			"",
			err1,
		},
	}
	for _, tt := range tests {
		fnGetProperty = func(kh uintptr, property *uint16) ([]byte, error) {
			return tt.out, tt.err
		}
		out, err := getPropertyStr(0, nil)
		if out != tt.want {
			t.Errorf("%s produced unexpected result: got %s, want %s", tt.desc, out, tt.want)
		}
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("%s produced unexpected error: got %v, want %v", tt.desc, err, tt.wantErr)
		}
	}
}

func TestDefaultWinCertStoreOptions(t *testing.T) {
	provider := ProviderMSSoftware
	container := "TestContainer"
	issuers := []string{"CN=Test CA"}
	intermediateIssuers := []string{"CN=Intermediate CA"}
	legacyKey := true

	opts := DefaultWinCertStoreOptions(provider, container, issuers, intermediateIssuers, legacyKey)

	if opts.Provider != provider {
		t.Errorf("Provider: got %s, want %s", opts.Provider, provider)
	}
	if opts.Container != container {
		t.Errorf("Container: got %s, want %s", opts.Container, container)
	}
	if len(opts.Issuers) != len(issuers) || opts.Issuers[0] != issuers[0] {
		t.Errorf("Issuers: got %v, want %v", opts.Issuers, issuers)
	}
	if len(opts.IntermediateIssuers) != len(intermediateIssuers) || opts.IntermediateIssuers[0] != intermediateIssuers[0] {
		t.Errorf("IntermediateIssuers: got %v, want %v", opts.IntermediateIssuers, intermediateIssuers)
	}
	if opts.LegacyKey != legacyKey {
		t.Errorf("LegacyKey: got %t, want %t", opts.LegacyKey, legacyKey)
	}
	if opts.CurrentUser != false {
		t.Errorf("CurrentUser: got %t, want %t", opts.CurrentUser, false)
	}
	if opts.StoreFlags != 0 {
		t.Errorf("StoreFlags: got %d, want %d", opts.StoreFlags, 0)
	}
}

func TestOpenWinCertStoreWithOptions(t *testing.T) {
	tests := []struct {
		name        string
		opts        WinCertStoreOptions
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid_options_current_user",
			opts: WinCertStoreOptions{
				Provider:            ProviderMSSoftware,
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           false,
				CurrentUser:         true,
				StoreFlags:          0,
			},
			expectError: false,
		},
		{
			name: "valid_options_machine_store",
			opts: WinCertStoreOptions{
				Provider:            ProviderMSSoftware,
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           false,
				CurrentUser:         false,
				StoreFlags:          0,
			},
			expectError: false,
		},
		{
			name: "valid_options_with_readonly_flag",
			opts: WinCertStoreOptions{
				Provider:            ProviderMSSoftware,
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           false,
				CurrentUser:         true,
				StoreFlags:          CertStoreReadOnly,
			},
			expectError: false,
		},
		{
			name: "valid_options_with_multiple_flags",
			opts: WinCertStoreOptions{
				Provider:            ProviderMSSoftware,
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           false,
				CurrentUser:         true,
				StoreFlags:          CertStoreReadOnly | CertStoreSaveToFile,
			},
			expectError: false,
		},
		{
			name: "invalid_provider",
			opts: WinCertStoreOptions{
				Provider:            "NonExistentProvider",
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           false,
				CurrentUser:         true,
				StoreFlags:          0,
			},
			expectError: true,
			errorMsg:    "unable to open crypto provider",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, err := OpenWinCertStoreWithOptions(tt.opts)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
				} else if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error to contain '%s', got: %v", tt.errorMsg, err)
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
				return
			}

			if store == nil {
				t.Error("Expected non-nil store")
				return
			}

			// Verify the store was configured correctly
			if store.ProvName != tt.opts.Provider {
				t.Errorf("Provider name: got %s, want %s", store.ProvName, tt.opts.Provider)
			}

			if store.container != tt.opts.Container {
				t.Errorf("Container: got %s, want %s", store.container, tt.opts.Container)
			}

			if len(store.issuers) != len(tt.opts.Issuers) {
				t.Errorf("Issuers length: got %d, want %d", len(store.issuers), len(tt.opts.Issuers))
			}

			if len(store.intermediateIssuers) != len(tt.opts.IntermediateIssuers) {
				t.Errorf("IntermediateIssuers length: got %d, want %d", len(store.intermediateIssuers), len(tt.opts.IntermediateIssuers))
			}

			if store.storeFlags != tt.opts.StoreFlags {
				t.Errorf("StoreFlags: got %d, want %d", store.storeFlags, tt.opts.StoreFlags)
			}

			// Test the isReadOnly method
			expectedReadOnly := (tt.opts.StoreFlags & CertStoreReadOnly) != 0
			if store.isReadOnly() != expectedReadOnly {
				t.Errorf("isReadOnly(): got %t, want %t", store.isReadOnly(), expectedReadOnly)
			}

			// Clean up
			if err := store.Close(); err != nil {
				t.Errorf("Error closing store: %v", err)
			}
		})
	}
}

func TestWinCertStore_isReadOnly(t *testing.T) {
	tests := []struct {
		name       string
		storeFlags uint32
		expected   bool
	}{
		{
			name:       "not_readonly",
			storeFlags: 0,
			expected:   false,
		},
		{
			name:       "readonly_only",
			storeFlags: CertStoreReadOnly,
			expected:   true,
		},
		{
			name:       "readonly_with_other_flags",
			storeFlags: CertStoreReadOnly | CertStoreSaveToFile,
			expected:   true,
		},
		{
			name:       "other_flags_without_readonly",
			storeFlags: CertStoreSaveToFile,
			expected:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &WinCertStore{
				storeFlags: tt.storeFlags,
			}

			result := store.isReadOnly()
			if result != tt.expected {
				t.Errorf("isReadOnly(): got %t, want %t", result, tt.expected)
			}
		})
	}
}

func TestWinCertStore_ReadOnlyOperations(t *testing.T) {
	// Create a read-only store for testing
	opts := WinCertStoreOptions{
		Provider:            ProviderMSSoftware,
		Container:           "TestReadOnlyContainer",
		Issuers:             []string{"CN=Test CA"},
		IntermediateIssuers: []string{"CN=Intermediate CA"},
		LegacyKey:           false,
		CurrentUser:         true,
		StoreFlags:          CertStoreReadOnly,
	}

	store, err := OpenWinCertStoreWithOptions(opts)
	if err != nil {
		t.Fatalf("Failed to open read-only store: %v", err)
	}
	defer store.Close()

	// Test that write operations are blocked
	t.Run("Generate_blocked", func(t *testing.T) {
		_, err := store.Generate(GenerateOpts{Algorithm: RSA, Size: 2048})
		if err == nil {
			t.Error("Expected Generate to fail in read-only mode")
		}
		if !strings.Contains(err.Error(), "read-only") {
			t.Errorf("Expected error to mention read-only, got: %v", err)
		}
	})

	t.Run("Store_blocked", func(t *testing.T) {
		// Create a dummy certificate for testing
		cert := &x509.Certificate{}
		err := store.Store(cert, cert)
		if err == nil {
			t.Error("Expected Store to fail in read-only mode")
		}
		if !strings.Contains(err.Error(), "read-only") {
			t.Errorf("Expected error to mention read-only, got: %v", err)
		}
	})

	t.Run("StoreWithDisposition_blocked", func(t *testing.T) {
		// Create a dummy certificate for testing
		cert := &x509.Certificate{}
		err := store.StoreWithDisposition(cert, cert, 1)
		if err == nil {
			t.Error("Expected StoreWithDisposition to fail in read-only mode")
		}
		if !strings.Contains(err.Error(), "read-only") {
			t.Errorf("Expected error to mention read-only, got: %v", err)
		}
	})

	t.Run("Remove_blocked", func(t *testing.T) {
		err := store.Remove(false)
		if err == nil {
			t.Error("Expected Remove to fail in read-only mode")
		}
		if !strings.Contains(err.Error(), "read-only") {
			t.Errorf("Expected error to mention read-only, got: %v", err)
		}
	})

	t.Run("Link_blocked", func(t *testing.T) {
		err := store.Link()
		if err == nil {
			t.Error("Expected Link to fail in read-only mode")
		}
		if !strings.Contains(err.Error(), "read-only") {
			t.Errorf("Expected error to mention read-only, got: %v", err)
		}
	})
}

func TestWinCertStore_StoreDomain(t *testing.T) {
	tests := []struct {
		name        string
		currentUser bool
		storeFlags  uint32
		expected    uint32
	}{
		{
			name:        "machine_store_no_flags",
			currentUser: false,
			storeFlags:  0,
			expected:    certStoreLocalMachine,
		},
		{
			name:        "user_store_no_flags",
			currentUser: true,
			storeFlags:  0,
			expected:    certStoreCurrentUser,
		},
		{
			name:        "machine_store_with_readonly",
			currentUser: false,
			storeFlags:  CertStoreReadOnly,
			expected:    certStoreLocalMachine,
		},
		{
			name:        "user_store_with_multiple_flags",
			currentUser: true,
			storeFlags:  CertStoreReadOnly | CertStoreSaveToFile,
			expected:    certStoreCurrentUser,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &WinCertStore{
				storeFlags: tt.storeFlags,
			}

			// Set the keyAccessFlags based on currentUser
			if !tt.currentUser {
				store.keyAccessFlags = nCryptMachineKey
			}

			result := store.storeDomain()
			if result != tt.expected {
				t.Errorf("storeDomain(): got %d, want %d", result, tt.expected)
			}
		})
	}
}

func TestWinCertStoreOptions_DeepCopy(t *testing.T) {
	// Test that the slices are deep-copied to prevent external modification
	originalIssuers := []string{"CN=Original CA"}
	originalIntermediateIssuers := []string{"CN=Original Intermediate CA"}

	opts := WinCertStoreOptions{
		Provider:            ProviderMSSoftware,
		Container:           "TestContainer",
		Issuers:             originalIssuers,
		IntermediateIssuers: originalIntermediateIssuers,
		LegacyKey:           false,
		CurrentUser:         true,
		StoreFlags:          0,
	}

	store, err := OpenWinCertStoreWithOptions(opts)
	if err != nil {
		t.Fatalf("Failed to open store: %v", err)
	}
	defer store.Close()

	// Modify the original slices
	originalIssuers[0] = "CN=Modified CA"
	originalIntermediateIssuers[0] = "CN=Modified Intermediate CA"

	// Verify that the store's internal slices were not affected
	if store.issuers[0] == "CN=Modified CA" {
		t.Error("Store's issuers slice was not deep-copied")
	}
	if store.intermediateIssuers[0] == "CN=Modified Intermediate CA" {
		t.Error("Store's intermediateIssuers slice was not deep-copied")
	}

	// Verify the correct values are preserved
	if store.issuers[0] != "CN=Original CA" {
		t.Errorf("Expected issuer 'CN=Original CA', got '%s'", store.issuers[0])
	}
	if store.intermediateIssuers[0] != "CN=Original Intermediate CA" {
		t.Errorf("Expected intermediate issuer 'CN=Original Intermediate CA', got '%s'", store.intermediateIssuers[0])
	}
}

func TestWinCertStoreOptions_LegacyKeyConfiguration(t *testing.T) {
	tests := []struct {
		name                 string
		legacyKey            bool
		expectedProvName     string
		expectedStorageFlags uintptr
	}{
		{
			name:                 "legacy_key_enabled",
			legacyKey:            true,
			expectedProvName:     ProviderMSLegacy,
			expectedStorageFlags: ncryptWriteKeyToLegacyStore,
		},
		{
			name:                 "legacy_key_disabled",
			legacyKey:            false,
			expectedProvName:     ProviderMSSoftware,
			expectedStorageFlags: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := WinCertStoreOptions{
				Provider:            ProviderMSSoftware,
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           tt.legacyKey,
				CurrentUser:         true,
				StoreFlags:          0,
			}

			store, err := OpenWinCertStoreWithOptions(opts)
			if err != nil {
				t.Fatalf("Failed to open store: %v", err)
			}
			defer store.Close()

			if store.ProvName != tt.expectedProvName {
				t.Errorf("ProvName: got %s, want %s", store.ProvName, tt.expectedProvName)
			}

			if store.keyStorageFlags != tt.expectedStorageFlags {
				t.Errorf("keyStorageFlags: got %d, want %d", store.keyStorageFlags, tt.expectedStorageFlags)
			}
		})
	}
}

func TestWinCertStoreOptions_KeyAccessFlags(t *testing.T) {
	tests := []struct {
		name                   string
		currentUser            bool
		expectedKeyAccessFlags uintptr
	}{
		{
			name:                   "current_user",
			currentUser:            true,
			expectedKeyAccessFlags: 0, // No machine key flag
		},
		{
			name:                   "machine_store",
			currentUser:            false,
			expectedKeyAccessFlags: nCryptMachineKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := WinCertStoreOptions{
				Provider:            ProviderMSSoftware,
				Container:           "TestContainer",
				Issuers:             []string{"CN=Test CA"},
				IntermediateIssuers: []string{"CN=Intermediate CA"},
				LegacyKey:           false,
				CurrentUser:         tt.currentUser,
				StoreFlags:          0,
			}

			store, err := OpenWinCertStoreWithOptions(opts)
			if err != nil {
				t.Fatalf("Failed to open store: %v", err)
			}
			defer store.Close()

			if store.keyAccessFlags != tt.expectedKeyAccessFlags {
				t.Errorf("keyAccessFlags: got %d, want %d", store.keyAccessFlags, tt.expectedKeyAccessFlags)
			}
		})
	}
}

func BenchmarkOpenWinCertStoreWithOptions(b *testing.B) {
	opts := WinCertStoreOptions{
		Provider:            ProviderMSSoftware,
		Container:           "BenchmarkContainer",
		Issuers:             []string{"CN=Benchmark CA"},
		IntermediateIssuers: []string{"CN=Benchmark Intermediate CA"},
		LegacyKey:           false,
		CurrentUser:         true,
		StoreFlags:          0,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store, err := OpenWinCertStoreWithOptions(opts)
		if err != nil {
			b.Fatalf("Failed to open store: %v", err)
		}
		store.Close()
	}
}

func TestCertByCommonName(t *testing.T) {
	// Open a valid, writable current-user store.
	opts := WinCertStoreOptions{
		Provider:            ProviderMSSoftware,
		Container:           "TestContainerForCNLookup",
		Issuers:             []string{"CN=Test CA"},
		IntermediateIssuers: []string{"CN=Intermediate CA"},
		LegacyKey:           false,
		CurrentUser:         true,
		StoreFlags:          0,
	}
	store, err := OpenWinCertStoreWithOptions(opts)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	// Create a self-signed cert with a unique CN.
	cn := fmt.Sprintf("__certtostore_%d__", time.Now().UnixNano())
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(5 * time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}

	// Insert the cert directly into the current-user MY store to avoid private key association.
	// Local constants for CertOpenStore.
	const (
		certStoreProvSystem        = 10 // CERT_STORE_PROV_SYSTEM
		certSystemStoreCurrentUser = 1 << 16
		x509ASN                    = 1     // X509_ASN_ENCODING
		pkcs7ASN                   = 65536 // PKCS_7_ASN_ENCODING
	)
	myW, err := windows.UTF16PtrFromString("MY")
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	h, err := windows.CertOpenStore(
		certStoreProvSystem,
		0,
		0,
		certSystemStoreCurrentUser,
		uintptr(unsafe.Pointer(myW)),
	)
	if err != nil {
		t.Fatalf("CertOpenStore: %v", err)
	}
	defer windows.CertCloseStore(h, 0)

	ctx, err := windows.CertCreateCertificateContext(
		x509ASN|pkcs7ASN,
		&cert.Raw[0],
		uint32(len(cert.Raw)),
	)
	if err != nil {
		t.Fatalf("CertCreateCertificateContext: %v", err)
	}
	defer windows.CertFreeCertificateContext(ctx)

	if err := windows.CertAddCertificateContextToStore(h, ctx, windows.CERT_STORE_ADD_ALWAYS, nil); err != nil {
		t.Fatalf("CertAddCertificateContextToStore: %v", err)
	}

	// Query by CN which is not expected in cert store
	_, _, _, err = store.CertByCommonName("nonexistent")
	if !errors.Is(err, cryptENotFound) {
		t.Fatalf("expected cryptENotFound error, got %v", err)
	}

	// Query by legitimate CN.
	found, foundCtx, chains, err := store.CertByCommonName(cn)
	if err != nil {
		t.Fatalf("CertByCommonName returned error: %v", err)
	}
	if found == nil {
		t.Fatal("expected a certificate, got nil")
	}
	if foundCtx == nil {
		t.Fatal("expected a cert context, got nil")
	}
	// Ensure cleanup: RemoveCertByContext frees foundCtx.
	defer func() {
		if delErr := RemoveCertByContext(foundCtx); delErr != nil {
			t.Fatalf("RemoveCertByContext: %v", delErr)
		}
	}()

	// Validate result.
	if found.Subject.CommonName != cn {
		t.Fatalf("unexpected CommonName: got %q, want %q", found.Subject.CommonName, cn)
	}
	if len(chains) == 0 || len(chains[0]) == 0 {
		t.Fatalf("expected at least one chain with one element, got %+v", chains)
	}
	if !found.Equal(chains[0][0]) {
		t.Errorf("chains[0][0] is not the leaf; got %v, want leaf %v", chains[0][0].Subject, found.Subject)
	}
}

func TestKeyMatchFromTime(t *testing.T) {
	type entry struct {
		name           string
		offset         time.Duration
		dir, untrusted bool
	}
	for _, tc := range []struct {
		name    string
		entries []entry
		want    string
	}{
		{
			name: "closest_trusted_regular_file",
			entries: []entry{
				{name: "0_subdir", dir: true},
				{name: keyTempPrefix + "1"},
				{name: "0_untrusted", untrusted: true},
				{name: "a_candidate", offset: 4 * time.Second},
				{name: "z_candidate", offset: time.Second},
			},
			want: "z_candidate",
		},
		{
			name:    "outside_tolerance",
			entries: []entry{{name: "late_candidate", offset: 10 * time.Second}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, now := t.TempDir(), time.Now()
			var untrusted []string
			for _, e := range tc.entries {
				p := filepath.Join(dir, e.name)
				if e.dir {
					if err := os.Mkdir(p, 0755); err != nil {
						t.Fatalf("os.Mkdir(%q) failed: %v", p, err)
					}
				} else if err := os.WriteFile(p, []byte("key"), 0600); err != nil {
					t.Fatalf("os.WriteFile(%q) failed: %v", p, err)
				}
				if err := os.Chtimes(p, now.Add(e.offset), now.Add(e.offset)); err != nil {
					t.Fatalf("os.Chtimes(%q) failed: %v", p, err)
				}
				if e.untrusted {
					untrusted = append(untrusted, p)
				}
			}
			withUntrustedPaths(t, untrusted...)
			got, err := keyMatchFromTime(now, dir)
			if err != nil {
				t.Fatalf("keyMatchFromTime(%v, %q) unexpected error: %v", now, dir, err)
			}
			want := ""
			if tc.want != "" {
				want = filepath.Join(dir, tc.want)
			}
			if got != want {
				t.Errorf("keyMatchFromTime(%v, %q) = %q, want %q", now, dir, got, want)
			}
		})
	}
}

func TestSetACL_NonExistentFile(t *testing.T) {
	tmpDir := t.TempDir()
	nonExistent := filepath.Join(tmpDir, "does_not_exist")

	err := setACL(nonExistent, "grant", "*S-1-1-0", "R")
	if err == nil {
		t.Fatal("setACL expected error for non-existent file, got nil")
	}
	if !strings.Contains(err.Error(), "unable to stat") {
		t.Errorf("setACL unexpected error string: got %q, want containing 'unable to stat'", err)
	}
}

func TestSetACL_NonRegularFile(t *testing.T) {
	tmpDir := t.TempDir()
	subDir := filepath.Join(tmpDir, "subdir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("failed to create subdir: %v", err)
	}

	err := setACL(subDir, "grant", "*S-1-1-0", "R")
	if err == nil {
		t.Fatal("setACL expected error for non-regular file (directory), got nil")
	}
	if !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("setACL unexpected error string: got %q, want containing 'is not a regular file'", err)
	}
}

func TestSetContainer(t *testing.T) {
	store, err := OpenWinCertStoreCurrentUser(ProviderMSSoftware, "initial-container", nil, nil, false)
	if err != nil {
		t.Fatalf("OpenWinCertStoreCurrentUser() unexpected error: %v", err)
	}
	defer store.Close()

	const want = "updated-container"
	store.SetContainer(want)
	if store.container != want {
		t.Errorf("store.SetContainer(%q): store.container = %q, want %q", want, store.container, want)
	}
}

func TestKey_SetACL(t *testing.T) {
	tmpDir := t.TempDir()
	cngFile := filepath.Join(tmpDir, "cng_key")
	capiFile := filepath.Join(tmpDir, "capi_key")
	untrustedFile := filepath.Join(tmpDir, "untrusted_key")
	mustWriteKeyFile(t, cngFile, "cng key")
	mustWriteKeyFile(t, capiFile, "capi key")
	mustWriteKeyFile(t, untrustedFile, "decoy")
	subDir := filepath.Join(tmpDir, "non_regular_dir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", subDir, err)
	}
	missingFile := filepath.Join(tmpDir, "missing_key")
	withUntrustedPaths(t, untrustedFile)

	tests := []struct {
		name            string
		container       string
		legacyContainer string
		sid             string
		perm            string
		wantErrSubstr   string
	}{
		{
			name:            "capi_only_regular_legacy_container",
			legacyContainer: capiFile,
		},
		{
			name:            "capi_only_missing_legacy_container",
			legacyContainer: missingFile,
			wantErrSubstr:   "unable to stat",
		},
		{
			name:      "cng_only_regular_container",
			container: cngFile,
		},
		{
			name:          "cng_only_missing_container",
			container:     missingFile,
			wantErrSubstr: "unable to stat",
		},
		{
			name:          "cng_only_non_regular_container",
			container:     subDir,
			wantErrSubstr: "is not a regular file",
		},
		{
			name:            "both_containers_regular",
			container:       cngFile,
			legacyContainer: capiFile,
		},
		{
			name:            "both_containers_legacy_non_regular",
			container:       cngFile,
			legacyContainer: subDir,
			wantErrSubstr:   "is not a regular file",
		},
		{
			name:          "both_containers_empty",
			wantErrSubstr: "both key container paths are empty",
		},
		{
			name:          "untrusted_owner_container",
			container:     untrustedFile,
			wantErrSubstr: "untrusted key file owner",
		},
		{
			name:      "unmapped_account_name",
			container: cngFile,
			sid:       "certtostore_unmapped_sid_test",
			perm:      "RX",
		},
		{
			name:          "invalid_permission_q",
			container:     cngFile,
			sid:           "*S-1-1-0",
			perm:          "Q",
			wantErrSubstr: "unable to grant Q access",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := &Key{Container: tc.container, LegacyContainer: tc.legacyContainer}
			sid, perm := tc.sid, tc.perm
			if sid == "" {
				sid, perm = "*S-1-1-0", "R"
			}
			err := key.SetACL("grant", sid, perm)
			if tc.wantErrSubstr == "" {
				if err != nil {
					t.Fatalf("key.SetACL(grant, %q, %q) on (%q, %q) unexpected error: %v", sid, perm, tc.container, tc.legacyContainer, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("key.SetACL(grant, %q, %q) on (%q, %q) = %v, want error containing %q", sid, perm, tc.container, tc.legacyContainer, err, tc.wantErrSubstr)
			}
		})
	}
}

func TestSoftwareKeyContainers(t *testing.T) {
	sid, err := UserSID()
	if err != nil {
		t.Fatalf("UserSID() unexpected error: %v", err)
	}
	type keyEntry struct {
		name      string
		offset    time.Duration
		untrusted bool
	}
	const (
		machine = certStoreLocalMachine
		user    = certStoreCurrentUser
	)

	tests := []struct {
		name, uniqueID            string
		storeDomain               uint32
		matchLegacy, omitCAPIDir  bool
		cng, capi                 []keyEntry
		wantCNG, wantCAPI, errSub string
	}{
		{name: "capi_only_local_machine", storeDomain: machine, uniqueID: "capi_unique_id", capi: []keyEntry{{name: "capi_unique_id"}}, wantCAPI: "capi_unique_id"},
		{
			name: "capi_with_matching_cng_local_machine", storeDomain: machine, matchLegacy: true, uniqueID: "capi_unique_id",
			cng: []keyEntry{{name: "cng_partner_id"}}, capi: []keyEntry{{name: "capi_unique_id"}},
			wantCNG: "cng_partner_id", wantCAPI: "capi_unique_id",
		},
		{name: "cng_only_local_machine", storeDomain: machine, uniqueID: "cng_unique_id", cng: []keyEntry{{name: "cng_unique_id"}}, wantCNG: "cng_unique_id"},
		{
			name: "cng_with_matching_capi_local_machine", storeDomain: machine, matchLegacy: true, uniqueID: "cng_unique_id",
			cng: []keyEntry{{name: "cng_unique_id"}}, capi: []keyEntry{{name: "capi_partner_id"}},
			wantCNG: "cng_unique_id", wantCAPI: "capi_partner_id",
		},
		{name: "capi_only_current_user", storeDomain: user, uniqueID: "capi_user_unique_id", capi: []keyEntry{{name: "capi_user_unique_id"}}, wantCAPI: "capi_user_unique_id"},
		{name: "missing_key_in_both_directories", storeDomain: machine, uniqueID: "missing_id", errSub: "unexpected key type"},
		{name: "invalid_store_domain", storeDomain: 0, uniqueID: "any_id", errSub: "unexpected store domain"},
		{
			name: "cng_ignores_untrusted_decoy", storeDomain: machine, matchLegacy: true, uniqueID: "cng_id",
			cng: []keyEntry{{name: "cng_id"}}, capi: []keyEntry{{name: keyTempPrefix + "1"}, {name: "0000_decoy", untrusted: true}},
			wantCNG: "cng_id",
		},
		{
			name: "dual_rsa_skips_closer_decoy", storeDomain: machine, matchLegacy: true, uniqueID: "cng_id",
			cng:     []keyEntry{{name: "cng_id"}},
			capi:    []keyEntry{{name: "0000_decoy", offset: 100 * time.Millisecond, untrusted: true}, {name: "zzzz_twin", offset: 2 * time.Second}},
			wantCNG: "cng_id", wantCAPI: "zzzz_twin",
		},
		{
			name: "machinekeys_squat_falls_through", storeDomain: machine, matchLegacy: true, uniqueID: "shared_id",
			cng: []keyEntry{{name: "shared_id"}}, capi: []keyEntry{{name: "shared_id", untrusted: true}}, wantCNG: "shared_id",
		},
		{
			name: "no_legacy_ignores_boot_key", storeDomain: machine, uniqueID: "cng_id",
			cng: []keyEntry{{name: "cng_id"}}, capi: []keyEntry{{name: "f686aace6942fb7f7ceb231212eef4a4_boot"}}, wantCNG: "cng_id",
		},
		{name: "missing_peer_dir", storeDomain: machine, matchLegacy: true, uniqueID: "cng_id", cng: []keyEntry{{name: "cng_id"}}, omitCAPIDir: true, wantCNG: "cng_id"},
		{
			name: "untrusted_in_both_directories", storeDomain: machine, uniqueID: "bad_id",
			cng: []keyEntry{{name: "bad_id", untrusted: true}}, capi: []keyEntry{{name: "bad_id", untrusted: true}}, errSub: "unexpected key type",
		},
		{name: "traversal_unique_id", storeDomain: machine, uniqueID: `..\evil`, errSub: "invalid key container location"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			t.Setenv("ProgramData", tmpDir)
			t.Setenv("AppData", tmpDir)

			cngDir := filepath.Join(tmpDir, "Microsoft", "Crypto", "Keys")
			capiDir := filepath.Join(tmpDir, "Microsoft", "Crypto", "RSA", "MachineKeys")
			if tc.storeDomain == certStoreCurrentUser {
				capiDir = filepath.Join(tmpDir, "Microsoft", "Crypto", "RSA", sid)
			}
			if err := os.MkdirAll(cngDir, 0755); err != nil {
				t.Fatalf("os.MkdirAll(%q) failed: %v", cngDir, err)
			}
			if !tc.omitCAPIDir {
				if err := os.MkdirAll(capiDir, 0755); err != nil {
					t.Fatalf("os.MkdirAll(%q) failed: %v", capiDir, err)
				}
			}

			now := time.Now()
			var untrusted []string
			for dir, entries := range map[string][]keyEntry{cngDir: tc.cng, capiDir: tc.capi} {
				for _, e := range entries {
					p := filepath.Join(dir, e.name)
					mustWriteKeyFile(t, p, "key material")
					if err := os.Chtimes(p, now.Add(e.offset), now.Add(e.offset)); err != nil {
						t.Fatalf("os.Chtimes(%q) failed: %v", p, err)
					}
					if e.untrusted {
						untrusted = append(untrusted, p)
					}
				}
			}
			withUntrustedPaths(t, untrusted...)

			gotCNG, gotCAPI, err := softwareKeyContainers(tc.uniqueID, tc.storeDomain, tc.matchLegacy)
			if tc.errSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("softwareKeyContainers(%q, %d, %t) = %v, want error containing %q", tc.uniqueID, tc.storeDomain, tc.matchLegacy, err, tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("softwareKeyContainers(%q, %d, %t) unexpected error: %v", tc.uniqueID, tc.storeDomain, tc.matchLegacy, err)
			}
			var wantCNG, wantCAPI string
			if tc.wantCNG != "" {
				wantCNG = filepath.Join(cngDir, tc.wantCNG)
			}
			if tc.wantCAPI != "" {
				wantCAPI = filepath.Join(capiDir, tc.wantCAPI)
			}
			if gotCNG != wantCNG || gotCAPI != wantCAPI {
				t.Errorf("softwareKeyContainers(%q, %d, %t) = (%q, %q), want (%q, %q)", tc.uniqueID, tc.storeDomain, tc.matchLegacy, gotCNG, gotCAPI, wantCNG, wantCAPI)
			}
		})
	}
}

func withUntrustedPaths(t *testing.T, paths ...string) {
	t.Helper()
	if len(paths) == 0 {
		return
	}
	untrusted := make(map[string]bool, len(paths))
	for _, p := range paths {
		untrusted[strings.ToLower(filepath.Clean(p))] = true
	}
	orig := fnCheckKeyOwner
	t.Cleanup(func() { fnCheckKeyOwner = orig })
	fnCheckKeyOwner = func(path string, h windows.Handle) error {
		if untrusted[strings.ToLower(filepath.Clean(path))] {
			return fmt.Errorf("untrusted key file owner for %q", path)
		}
		return checkKeyOwner(path, h)
	}
}

func mustWriteKeyFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", path, err)
	}
}

func TestIsTrustedKeyOwner(t *testing.T) {
	sid := func(s string) *windows.SID {
		v, err := windows.StringToSid(s)
		if err != nil {
			t.Fatalf("windows.StringToSid(%q) failed: %v", s, err)
		}
		return v
	}
	caller := sid("S-1-5-21-100-200-300-1001")
	for _, tc := range []struct {
		name          string
		owner, caller *windows.SID
		want          bool
	}{
		{name: "system", owner: sid("S-1-5-18"), caller: caller, want: true},
		{name: "administrators", owner: sid("S-1-5-32-544"), caller: caller, want: true},
		{name: "matching_caller", owner: caller, caller: caller, want: true},
		{name: "different_user", owner: sid("S-1-5-21-100-200-300-9999"), caller: caller, want: false},
		{name: "nil_owner", caller: caller, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTrustedKeyOwner(tc.owner, tc.caller); got != tc.want {
				t.Errorf("isTrustedKeyOwner(%v, %v) = %v, want %v", tc.owner, tc.caller, got, tc.want)
			}
		})
	}
}

func TestCheckKeyOwner(t *testing.T) {
	// System32 DLLs are WinSxS-hardlinked, so call checkKeyOwner directly.
	tmp := filepath.Join(t.TempDir(), "owned_key")
	mustWriteKeyFile(t, tmp, "key")
	sysDLL := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")
	for _, tc := range []struct {
		name, path, wantErr string
	}{
		{name: "caller_owned_temp_file", path: tmp},
		{name: "trusted_installer_dll", path: sysDLL, wantErr: "untrusted key file owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(tc.path)
			if err != nil {
				t.Fatalf("os.Open(%q) failed: %v", tc.path, err)
			}
			defer f.Close()
			err = checkKeyOwner(tc.path, windows.Handle(f.Fd()))
			if tc.wantErr == "" && err != nil {
				t.Fatalf("checkKeyOwner(%q) unexpected error: %v", tc.path, err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("checkKeyOwner(%q) = %v, want error containing %q", tc.path, err, tc.wantErr)
			}
		})
	}
}

func TestShouldMatchLegacy(t *testing.T) {
	for _, tc := range []struct {
		name, prov, alg string
		want            bool
	}{
		{name: "legacy_rsa", prov: ProviderMSLegacy, alg: "RSA", want: true},
		{name: "legacy_ecdsa", prov: ProviderMSLegacy, alg: "ECDSA", want: false},
		{name: "software_rsa", prov: ProviderMSSoftware, alg: "RSA", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (&WinCertStore{ProvName: tc.prov}).shouldMatchLegacy(tc.alg); got != tc.want {
				t.Errorf("shouldMatchLegacy(%q) for %q = %v, want %v", tc.alg, tc.prov, got, tc.want)
			}
		})
	}
}

func TestOpenKeyFile(t *testing.T) {
	tmpDir := t.TempDir()
	wantMtime := time.Now().Add(-time.Minute).Truncate(time.Second)
	regFile := filepath.Join(tmpDir, "regular_key")
	mustWriteKeyFile(t, regFile, "key")
	if err := os.Chtimes(regFile, wantMtime, wantMtime); err != nil {
		t.Fatalf("os.Chtimes(%q) failed: %v", regFile, err)
	}
	junctionTarget := filepath.Join(tmpDir, "junction_target")
	mustWriteKeyFile(t, filepath.Join(junctionTarget, "secret"), "s")
	junctionPath := filepath.Join(tmpDir, "dir_junction")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionPath, junctionTarget).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J %q %q failed: %v (%s)", junctionPath, junctionTarget, err, out)
	}
	t.Cleanup(func() { _ = os.Remove(junctionPath) })

	linkSrc, linkDst := filepath.Join(tmpDir, "link_src"), filepath.Join(tmpDir, "link_dst")
	mustWriteKeyFile(t, linkSrc, "key")
	if err := os.Link(linkSrc, linkDst); err != nil {
		t.Fatalf("os.Link(%q, %q) failed: %v", linkSrc, linkDst, err)
	}

	for _, tc := range []struct {
		name, path, wantErr string
	}{
		{name: "regular_file", path: regFile},
		{name: "directory_junction", path: junctionPath, wantErr: "is not a regular file"},
		{name: "hardlinked_file", path: linkDst, wantErr: "unexpected hardlink count 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mtime, err := statKeyFile(tc.path)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("statKeyFile(%q) = %v, want error containing %q", tc.path, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("statKeyFile(%q) unexpected error: %v", tc.path, err)
			}
			if !mtime.Equal(wantMtime) {
				t.Errorf("statKeyFile(%q) mtime = %v, want %v", tc.path, mtime, wantMtime)
			}
		})
	}
}

func TestCopyFile(t *testing.T) {
	const (
		longExisting = "existing-longer-destination-key-content-that-must-be-truncated"
		shortPayload = "short-key"
	)
	for _, tc := range []struct {
		name, srcData, dstInit, wantDst string
		dstAttrs                        uint32
		untrustedSrc, untrustedDst      bool
		wantErr                         bool
	}{
		{
			name:    "new_destination",
			srcData: "fresh-key-material",
			wantDst: "fresh-key-material",
		},
		{
			name:     "overwrites_system_readonly_dst_with_shorter_src",
			srcData:  shortPayload,
			dstInit:  longExisting,
			dstAttrs: windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_READONLY,
			wantDst:  shortPayload,
		},
		{
			name:         "rejects_untrusted_src_existing_dst",
			srcData:      "decoy",
			untrustedSrc: true,
			dstInit:      "keep-intact",
			wantErr:      true,
			wantDst:      "keep-intact",
		},
		{
			name:         "rejects_untrusted_readonly_dst",
			srcData:      shortPayload,
			dstInit:      "keep-ro",
			dstAttrs:     windows.FILE_ATTRIBUTE_READONLY,
			untrustedDst: true,
			wantErr:      true,
			wantDst:      "keep-ro",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			src, dst := filepath.Join(tmpDir, "src_key"), filepath.Join(tmpDir, "dst_key")
			mustWriteKeyFile(t, src, tc.srcData)
			var untrusted []string
			if tc.untrustedSrc {
				untrusted = append(untrusted, src)
			}
			if tc.dstInit != "" {
				mustWriteKeyFile(t, dst, tc.dstInit)
				if tc.dstAttrs != 0 {
					p, err := windows.UTF16PtrFromString(dst)
					if err != nil || windows.SetFileAttributes(p, tc.dstAttrs) != nil {
						t.Fatalf("SetFileAttributes(%q, %#x) failed", dst, tc.dstAttrs)
					}
					t.Cleanup(func() { _ = windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_NORMAL) })
				}
			}
			if tc.untrustedDst {
				untrusted = append(untrusted, dst)
			}
			withUntrustedPaths(t, untrusted...)

			if err := copyFile(src, dst); (err != nil) != tc.wantErr {
				t.Fatalf("copyFile(%q, %q) error = %v, wantErr %v", src, dst, err, tc.wantErr)
			}
			if matches, _ := filepath.Glob(filepath.Join(tmpDir, keyTempPrefix+"*")); len(matches) != 0 {
				t.Errorf("copyFile(%q, %q) left temporary files: %v", src, dst, matches)
			}
			if got, err := os.ReadFile(dst); err != nil || string(got) != tc.wantDst {
				t.Errorf("os.ReadFile(%q) = (%q, %v), want (%q, nil)", dst, got, err, tc.wantDst)
			}
		})
	}
}

func TestWinCertStore_LegacyMachineKeyContainers(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("creating machine keys requires an elevated token")
	}
	const ppUniqueContainer = 36 // PP_UNIQUE_CONTAINER
	container := fmt.Sprintf("certtostore-legacy-test-%d", time.Now().UnixNano())
	containerW, legacyProvW := wide(container), wide(ProviderMSLegacy)
	store, err := OpenWinCertStore(ProviderMSSoftware, container, nil, nil, true)
	if err != nil {
		t.Fatalf("OpenWinCertStore(%q, legacyKey=true) failed: %v", container, err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var key *Key
	t.Cleanup(func() {
		if key != nil {
			_ = freeObject(key.handle)
		}
		var kh uintptr
		if r, _, _ := nCryptOpenKey.Call(store.Prov, uintptr(unsafe.Pointer(&kh)), uintptr(unsafe.Pointer(containerW)), 0, store.keyAccessFlags); r == 0 {
			if r, _, err := nCryptDeleteKey.Call(kh, 0); r != 0 {
				_ = freeObject(kh)
				t.Errorf("NCryptDeleteKey(%q) returned %#x: %v", container, r, err)
			}
		}
		var h windows.Handle
		_ = windows.CryptAcquireContext(&h, containerW, legacyProvW, windows.PROV_RSA_FULL, windows.CRYPT_DELETEKEYSET|windows.CRYPT_MACHINE_KEYSET)
	})

	signer, err := store.Generate(GenerateOpts{Algorithm: RSA, Size: 2048})
	if err != nil {
		t.Fatalf("store.Generate(RSA 2048) in %q failed: %v", container, err)
	}
	var ok bool
	if key, ok = signer.(*Key); !ok {
		t.Fatalf("store.Generate(RSA 2048) in %q returned %T, want *Key", container, signer)
	}

	var prov windows.Handle
	if err := windows.CryptAcquireContext(&prov, containerW, legacyProvW, windows.PROV_RSA_FULL, windows.CRYPT_MACHINE_KEYSET|windows.CRYPT_SILENT); err != nil {
		t.Fatalf("CryptAcquireContext(%q, machine) failed: %v", container, err)
	}
	defer windows.CryptReleaseContext(prov, 0)
	buf := make([]byte, windows.MAX_PATH)
	n := uint32(len(buf))
	getProvParam := windows.NewLazySystemDLL("advapi32.dll").NewProc("CryptGetProvParam")
	if r, _, err := getProvParam.Call(uintptr(prov), ppUniqueContainer, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0); r == 0 {
		t.Fatalf("CryptGetProvParam(%q, PP_UNIQUE_CONTAINER) failed: %v", container, err)
	}
	cryptoDir := filepath.Join(os.Getenv("ProgramData"), "Microsoft", "Crypto")
	wantLegacy := filepath.Join(cryptoDir, "RSA", "MachineKeys", strings.TrimRight(string(buf[:n]), "\x00"))
	if !strings.EqualFold(key.LegacyContainer, wantLegacy) {
		t.Fatalf("key.LegacyContainer = %q, want %q for container %q", key.LegacyContainer, wantLegacy, container)
	}
	if wantDir := filepath.Join(cryptoDir, "Keys"); !strings.EqualFold(filepath.Dir(key.Container), wantDir) {
		t.Fatalf("key.Container = %q, want a file in %q", key.Container, wantDir)
	}
	if err := key.SetACL("grant", "*S-1-5-11", "R"); err != nil {
		t.Fatalf("key.SetACL(grant, *S-1-5-11, R) on (%q, %q) failed: %v", key.Container, key.LegacyContainer, err)
	}
	for _, p := range []string{key.Container, key.LegacyContainer} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q) failed: %v", p, err)
		}
		if sddl := sd.String(); !strings.Contains(sddl, ";AU)") && !strings.Contains(sddl, ";S-1-5-11)") {
			t.Errorf("DACL of %q = %q, want Authenticated Users grant", p, sddl)
		}
	}
}
