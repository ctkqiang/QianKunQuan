package cvedb

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"QianKunQuan/internal/model"
)

// TestNewCVEDatabasePureGo 验证数据库在无 CGO 环境下可以打开、建表、写入与查询。
// 这是 Termux/Android 部署的关键回归测试：驱动必须是纯 Go 实现。
func TestNewCVEDatabasePureGo(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nested", "cve_data.db")

	db, err := NewCVEDatabase(dbPath)
	if err != nil {
		t.Fatalf("NewCVEDatabase() error = %v", err)
	}
	defer db.Close()

	hasData, err := db.HasData()
	if err != nil {
		t.Fatalf("HasData() error = %v", err)
	}
	if hasData {
		t.Fatalf("new database should be empty")
	}

	cve := model.CVE{
		ID:           "CVE-2022-0543",
		Description:  "Redis Lua sandbox escape (Debian/Ubuntu packages)",
		CVSSScore:    10.0,
		CVSSSeverity: "CRITICAL",
		Published:    time.Date(2022, 2, 18, 0, 0, 0, 0, time.UTC),
		Modified:     time.Date(2022, 2, 18, 0, 0, 0, 0, time.UTC),
		AffectedSoftware: []model.AffectedSoftware{
			{
				Vendor:  "redis",
				Product: "redis",
				Version: "5.0",
				CPEs:    []string{"cpe:2.3:a:redis:redis:5.0:*:*:*:*:*:*:*"},
			},
		},
	}

	if err := db.InsertCVE(cve); err != nil {
		t.Fatalf("InsertCVE() error = %v", err)
	}

	count, err := db.GetCveCount()
	if err != nil {
		t.Fatalf("GetCveCount() error = %v", err)
	}
	if count != 1 {
		t.Fatalf("GetCveCount() = %d, want 1", count)
	}

	found, err := db.LookupCVEs(model.ServiceInfo{Name: "redis", Version: "5.0"})
	if err != nil {
		t.Fatalf("LookupCVEs() error = %v", err)
	}
	if len(found) != 1 || found[0].CVEID != cve.ID {
		t.Fatalf("LookupCVEs() = %+v, want one result with id %s", found, cve.ID)
	}
	if found[0].Score != 10.0 {
		t.Fatalf("LookupCVEs() score = %v, want 10", found[0].Score)
	}
}

// TestNewCVEDatabaseCreatesFeedsDir 确认 feeds 目录随数据库目录一起被创建。
func TestNewCVEDatabaseCreatesFeedsDir(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve_data.db")

	db, err := NewCVEDatabase(dbPath)
	if err != nil {
		t.Fatalf("NewCVEDatabase() error = %v", err)
	}
	defer db.Close()

	info, err := os.Stat(filepath.Join(dir, "feeds"))
	if err != nil || !info.IsDir() {
		t.Fatalf("feeds dir missing: err=%v", err)
	}
}
