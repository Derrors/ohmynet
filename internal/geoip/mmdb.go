// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/geo/geo.service.ts
package geoip

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const defaultMMDBRecheckInterval = 15 * time.Second

type mmdbFileSig struct {
	exists bool
	mtime  int64
	size   int64
}

type mmdbBundle struct {
	dir        string
	citySig    mmdbFileSig
	asnSig     mmdbFileSig
	countrySig mmdbFileSig

	cityReader    *maxminddb.Reader
	asnReader     *maxminddb.Reader
	countryReader *maxminddb.Reader
}

func (b *mmdbBundle) close() {
	if b == nil {
		return
	}
	if b.cityReader != nil {
		_ = b.cityReader.Close()
	}
	if b.asnReader != nil {
		_ = b.asnReader.Close()
	}
	if b.countryReader != nil {
		_ = b.countryReader.Close()
	}
}

type mmdbCityRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	Continent struct {
		Code  string            `maxminddb:"code"`
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"continent"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Traits struct {
		AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
		AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
		Domain                       string `maxminddb:"domain"`
	} `maxminddb:"traits"`
}

type mmdbASNRecord struct {
	AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

// mmdbManager 管理本地 MMDB reader，支持无锁读热加载与替换。
type mmdbManager struct {
	mu              sync.RWMutex
	bundle          *mmdbBundle
	lastCheck       time.Time
	recheckInterval time.Duration
	now             func() time.Time
	logger          *slog.Logger
}

func newMMDBManager(recheckInterval time.Duration, nowFn func() time.Time, logger *slog.Logger) *mmdbManager {
	if recheckInterval <= 0 {
		recheckInterval = defaultMMDBRecheckInterval
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &mmdbManager{
		recheckInterval: recheckInterval,
		now:             nowFn,
		logger:          logger,
	}
}

// MissingFiles 检查指定目录缺少哪些必需 MMDB 文件（无副作用）。
func MissingMMDBFiles(dir string) []string {
	var missing []string
	for _, f := range []string{CityMMDBFile, ASNMMDBFile} {
		p := filepath.Join(dir, f)
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Size() == 0 {
			missing = append(missing, f)
		}
	}
	return missing
}

// ValidateMMDBFile 校验磁盘文件能否被 maxminddb-golang 正常打开。
func ValidateMMDBFile(path string) error {
	r, err := maxminddb.Open(path)
	if err != nil {
		return fmt.Errorf("invalid mmdb file %s: %w", filepath.Base(path), err)
	}
	defer r.Close()
	if r.Metadata.DatabaseType == "" {
		return fmt.Errorf("invalid mmdb metadata in %s", filepath.Base(path))
	}
	return nil
}

// Lookup 查询本地 MMDB（若文件变更则自动热重载，绝不中断并发查询）。
// 返回 (loc, ready, err)：ready=false 表示必需 MMDB 文件未就绪。
func (m *mmdbManager) Lookup(dir string, addr netip.Addr) (*Location, bool, error) {
	if err := m.ensureLoaded(dir, false); err != nil {
		return nil, false, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bundle == nil || m.bundle.cityReader == nil || m.bundle.asnReader == nil {
		return nil, false, nil
	}

	ip := net.IP(addr.AsSlice())
	var cityRec mmdbCityRecord
	if err := m.bundle.cityReader.Lookup(ip, &cityRec); err != nil {
		return nil, true, fmt.Errorf("mmdb city lookup: %w", err)
	}
	var asnRec mmdbASNRecord
	if err := m.bundle.asnReader.Lookup(ip, &asnRec); err != nil {
		return nil, true, fmt.Errorf("mmdb asn lookup: %w", err)
	}
	var countryRec mmdbCityRecord
	if m.bundle.countryReader != nil {
		_ = m.bundle.countryReader.Lookup(ip, &countryRec)
	}

	countryCode := firstNonEmpty(cityRec.Country.ISOCode, countryRec.Country.ISOCode, "Unknown")
	countryName := firstNonEmpty(
		pickLocalizedName(cityRec.Country.Names),
		pickLocalizedName(countryRec.Country.Names),
		countryCode,
	)
	continentCode := firstNonEmpty(cityRec.Continent.Code, countryRec.Continent.Code, "Unknown")
	continentName := firstNonEmpty(
		pickLocalizedName(cityRec.Continent.Names),
		pickLocalizedName(countryRec.Continent.Names),
		"Unknown",
	)
	cityName := pickLocalizedName(cityRec.City.Names)

	asnNum := asnRec.AutonomousSystemNumber
	if asnNum == 0 {
		asnNum = cityRec.Traits.AutonomousSystemNumber
	}
	if asnNum == 0 {
		asnNum = countryRec.Traits.AutonomousSystemNumber
	}
	asnStr := ""
	if asnNum > 0 {
		asnStr = fmt.Sprintf("AS%d", asnNum)
	}
	asnOrg := firstNonEmpty(
		asnRec.AutonomousSystemOrganization,
		cityRec.Traits.AutonomousSystemOrganization,
		countryRec.Traits.AutonomousSystemOrganization,
	)
	asDomain := firstNonEmpty(cityRec.Traits.Domain, countryRec.Traits.Domain)

	return &Location{
		Country:       countryCode,
		CountryName:   firstNonEmpty(countryName, "Unknown"),
		City:          cityName,
		ASN:           asnStr,
		ASName:        asnOrg,
		ASDomain:      asDomain,
		Continent:     continentCode,
		ContinentName: continentName,
	}, true, nil
}

// Reload 强制重新检测并热加载目录中的 MMDB 文件（供下载完成或配置变更后立即调用）。
func (m *mmdbManager) Reload(dir string) error {
	return m.ensureLoaded(dir, true)
}

func (m *mmdbManager) Close() {
	m.mu.Lock()
	old := m.bundle
	m.bundle = nil
	m.mu.Unlock()
	old.close()
}

func (m *mmdbManager) ensureLoaded(dir string, force bool) error {
	absDir := dir
	if abs, err := filepath.Abs(dir); err == nil {
		absDir = abs
	}

	now := m.now()
	m.mu.RLock()
	cur := m.bundle
	fresh := cur != nil && cur.dir == absDir && !force && now.Sub(m.lastCheck) < m.recheckInterval
	m.mu.RUnlock()
	if fresh {
		return nil
	}

	cityPath := filepath.Join(absDir, CityMMDBFile)
	asnPath := filepath.Join(absDir, ASNMMDBFile)
	countryPath := filepath.Join(absDir, CountryMMDBFile)

	citySig := statFileSig(cityPath)
	asnSig := statFileSig(asnPath)
	countrySig := statFileSig(countryPath)

	m.mu.RLock()
	cur = m.bundle
	unchanged := cur != nil &&
		cur.dir == absDir &&
		citySig.exists && asnSig.exists &&
		cur.citySig == citySig &&
		cur.asnSig == asnSig &&
		cur.countrySig == countrySig
	m.mu.RUnlock()
	if unchanged {
		m.mu.Lock()
		m.lastCheck = now
		m.mu.Unlock()
		return nil
	}

	if !citySig.exists || !asnSig.exists {
		m.mu.Lock()
		old := m.bundle
		m.bundle = nil
		m.lastCheck = now
		m.mu.Unlock()
		old.close()
		return nil
	}

	// 先在锁外完整打开新 reader，确保失败时不中断旧 reader 的并发查询。
	cityReader, err := maxminddb.Open(cityPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", CityMMDBFile, err)
	}
	asnReader, err := maxminddb.Open(asnPath)
	if err != nil {
		_ = cityReader.Close()
		return fmt.Errorf("open %s: %w", ASNMMDBFile, err)
	}
	var countryReader *maxminddb.Reader
	if countrySig.exists {
		if r, err := maxminddb.Open(countryPath); err == nil {
			countryReader = r
		}
	}

	next := &mmdbBundle{
		dir:           absDir,
		citySig:       citySig,
		asnSig:        asnSig,
		countrySig:    countrySig,
		cityReader:    cityReader,
		asnReader:     asnReader,
		countryReader: countryReader,
	}

	m.mu.Lock()
	old := m.bundle
	m.bundle = next
	m.lastCheck = now
	m.mu.Unlock()

	if old != nil {
		m.logger.Info("reloaded local GeoIP MMDB files", "dir", absDir)
		old.close()
	} else {
		m.logger.Info("loaded local GeoIP MMDB files", "dir", absDir)
	}
	return nil
}

func statFileSig(p string) mmdbFileSig {
	info, err := os.Stat(p)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return mmdbFileSig{}
	}
	return mmdbFileSig{
		exists: true,
		mtime:  info.ModTime().UnixNano(),
		size:   info.Size(),
	}
}

func pickLocalizedName(names map[string]string) string {
	if len(names) == 0 {
		return ""
	}
	if v := names["en"]; v != "" {
		return v
	}
	if v := names["zh-CN"]; v != "" {
		return v
	}
	for _, v := range names {
		if v != "" {
			return v
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
