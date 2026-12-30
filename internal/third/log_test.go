package third

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The SDK writes its rotating log files through
// log.InitLoggerFromConfig("open-im-sdk-core", ...) (open_im_sdk/init_login.go),
// so an uploadable log file is named "open-im-sdk-core.<yyyy-mm-dd>".
//
// The upstream expectations used OpenIM *server* log names
// ("OpenIM.log.all.<date>", "OpenIM.CronTask.log.all.<date>"), which the SDK
// never produces: checkLogPath matched nothing, the length check failed, and
// the loop that followed then panicked with an index out of range on the empty
// result instead of reporting the mismatch.
func TestLogMatch(t *testing.T) {
	filenames := []string{
		"log1.txt",
		"log2.log",
		"log3.log.txt",
		"log4.log.2022-01-01",
		"log5.log.2022-01-01.txt",
		"log20230918.log",
		"OpenIM.CronTask.log.all.2023-09-18",
		"OpenIM.log.all.2023-09-18",
		"open-im-sdk-core.2023-09-18",
		"open-im-sdk-core.2023-09-18.log",
		"open-im-sdk-core.2023-09-18.zip",
	}

	expected := []string{
		"open-im-sdk-core.2023-09-18",
	}

	var actual []string
	for _, filename := range filenames {
		if checkLogPath(filename) {
			actual = append(actual, filename)
		}
	}

	if len(actual) != len(expected) {
		t.Fatalf("Expected %d matches, but got %d: %v", len(expected), len(actual), actual)
	}
	for i := range expected {
		if actual[i] != expected[i] {
			t.Errorf("Expected match %d to be %q, but got %q", i, expected[i], actual[i])
		}
	}
}

// TestName lists a log directory and zips the files it finds.
//
// The upstream version read the hard-coded path
// "C:\Users\openIM\Desktop\testlog" and panicked when it did not exist.
func TestName(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "open-im-sdk-core.2023-11-15")
	if err := os.WriteFile(src, []byte("first\nsecond\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if _, err := entry.Info(); err != nil {
			t.Fatal(err)
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 file in the log directory, got %d", len(files))
	}

	zipPath := filepath.Join(dir, "test1.zip")
	if err := zipFiles(context.Background(), zipPath, files); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(zipPath); err != nil {
		t.Fatalf("log archive was not created: %v", err)
	}
}
