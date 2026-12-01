package cli

import "testing"

func TestLookupScanMode(t *testing.T) {
	fast, ok, err := lookupScanMode("fast")
	if err != nil || !ok {
		t.Fatalf("lookupScanMode(fast) ok=%v err=%v", ok, err)
	}
	if fast.Threads != 500 || fast.Timeout != 2 {
		t.Fatalf("fast profile = %+v, want threads 500 timeout 2", fast)
	}

	sneaky, ok, err := lookupScanMode("SNEAKY")
	if err != nil || !ok {
		t.Fatalf("lookupScanMode(SNEAKY) ok=%v err=%v", ok, err)
	}
	if sneaky.Threads != 10 || sneaky.Timeout != 8 {
		t.Fatalf("sneaky profile = %+v", sneaky)
	}

	if _, ok, err := lookupScanMode("default"); ok || err != nil {
		t.Fatalf("default mode should not override profile, ok=%v err=%v", ok, err)
	}

	if _, _, err := lookupScanMode("turbo"); err == nil {
		t.Fatalf("unknown mode should return an error")
	}
}

func TestApplyScanModeRespectsExplicitFlags(t *testing.T) {
	timeout, threads := 3, 200

	// 用户显式给了 -th 999，模式不应覆盖
	if err := applyScanMode(&timeout, &threads, map[string]bool{"th": true}, "fast"); err != nil {
		t.Fatalf("applyScanMode error = %v", err)
	}
	if threads != 200 {
		t.Fatalf("threads = %d, want explicit 200 preserved", threads)
	}
	if timeout != 2 {
		t.Fatalf("timeout = %d, want fast profile 2", timeout)
	}

	// 全部未显式指定时按模式覆盖
	timeout, threads = 3, 200
	if err := applyScanMode(&timeout, &threads, map[string]bool{}, "sneaky"); err != nil {
		t.Fatalf("applyScanMode error = %v", err)
	}
	if threads != 10 || timeout != 8 {
		t.Fatalf("sneaky applied timeout=%d threads=%d, want 8/10", timeout, threads)
	}
}
