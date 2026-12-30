package probe

import "testing"

func TestProbe_MacSkipsImagesAndShares(t *testing.T) {
	if !macSkip("apfs", []string{"ro", "nobrowse"}) || !macSkip("smbfs", []string{"rw"}) {
		t.Fatal("read-only images and network shares should be skipped")
	}
	if macSkip("apfs", []string{"rw", "nobrowse"}) {
		t.Fatal("the writable data volume must still be checked")
	}
}
