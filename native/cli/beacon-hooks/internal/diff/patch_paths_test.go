package diff

import (
	"reflect"
	"testing"
)

func TestPatchPathsCoversEveryHeaderAndMoveDestination(t *testing.T) {
	patch := "*** Begin Patch\r\n" +
		"*** Update File: a.go\r\n@@\n-x\n+y\n" +
		"*** Add File: b.go\n+*** Update File: not-a-header.go\n" +
		"*** Update File: old.go\n*** Move to: new/place.go\n" +
		"*** Delete File: gone.go\n" +
		"*** Update File: a.go\n" +
		"*** End Patch"
	want := []string{"a.go", "b.go", "old.go", "new/place.go", "gone.go"}
	if got := PatchPaths(patch); !reflect.DeepEqual(got, want) {
		t.Fatalf("PatchPaths = %v, want %v", got, want)
	}
}

func TestPatchPathsReturnsNilWhenNoPath(t *testing.T) {
	for _, patch := range []string{"", "*** Begin Patch\n*** End Patch", "*** Update File:   \n", "garbage"} {
		if got := PatchPaths(patch); got != nil {
			t.Fatalf("PatchPaths(%q) = %v, want nil", patch, got)
		}
	}
}
