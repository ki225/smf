/*
 * SMF Configuration Factory
 */

package factory

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/davecgh/go-spew/spew"
	"github.com/google/uuid"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/smf/internal/logger"
	"github.com/free5gc/util/nfheartbeat"
)

const (
	SmfDefaultTLSKeyLogPath      = "./log/smfsslkey.log"
	SmfDefaultCertPemPath        = "./cert/smf.pem"
	SmfDefaultPrivateKeyPath     = "./cert/smf.key"
	SmfDefaultConfigPath         = "./config/smfcfg.yaml"
	SmfDefaultUERoutingPath      = "./config/uerouting.yaml"
	SmfDefaultNfInstanceIdEnvVar = "SMF_NF_INSTANCE_ID"
	SmfSbiDefaultIPv4            = "127.0.0.2"
	SmfSbiDefaultPort            = 8000
	SmfSbiDefaultScheme          = "https"
	SmfMetricsDefaultEnabled     = false
	SmfMetricsDefaultPort        = 9091
	SmfMetricsDefaultScheme      = "https"
	SmfMetricsDefaultNamespace   = "free5gc"
	SmfDefaultNrfUri             = "https://127.0.0.10:8000"
	SmfEventExposureResUriPrefix = "/nsmf-event-exposure/v1"
	SmfPdusessionResUriPrefix    = "/nsmf-pdusession/v1"
	SmfOamUriPrefix              = "/nsmf-oam/v1"
	SmfCallbackUriPrefix         = "/nsmf-callback/v1"
	NrfDiscUriPrefix             = "/nnrf-disc/v1"
	UdmSdmUriPrefix              = "/nudm-sdm/v1"
	PcfSmpolicycontrolUriPrefix  = "/npcf-smpolicycontrol/v1"
	UpiUriPrefix                 = "/upi/v1"
)

type Config struct {
	Info          *Info          `yaml:"info" valid:"required"`
	Configuration *Configuration `yaml:"configuration" valid:"required"`
	Logger        *Logger        `yaml:"logger" valid:"required"`
	sync.RWMutex
}

func (c *Config) Validate() (bool, error) {
	govalidator.TagMap["scheme"] = func(str string) bool {
		return str == SmfSbiDefaultScheme || str == "http"
	}

	if configuration := c.Configuration; configuration != nil {
		if result, err := configuration.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

func (c *Config) Print() {
	spew.Config.Indent = "\t"
	str := spew.Sdump(c.Configuration)
	logger.CfgLog.Infof("==================================================")
	logger.CfgLog.Infof("%s", str)
	logger.CfgLog.Infof("==================================================")
}

type Info struct {
	Version     string `yaml:"version,omitempty" valid:"required,in(1.0.7)"`
	Description string `yaml:"description,omitempty" valid:"type(string)"`
}

func (i *Info) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(i)
	return result, appendInvalid(err)
}

type Configuration struct {
	ReadIdleTimeout      *time.Duration       `yaml:"readIdleTimeout,omitempty" valid:"optional"`
	PingTimeout          *time.Duration       `yaml:"pingTimeout,omitempty" valid:"optional"`
	IdleTimeout          *time.Duration       `yaml:"idleTimeout,omitempty" valid:"optional"`
	SmfName              string               `yaml:"smfName" valid:"type(string),required"`
	NfInstanceId         string               `yaml:"nfInstanceId,omitempty" valid:"optional,uuidv4"`
	SharedNfInstanceId   string               `yaml:"sharedNfInstanceId,omitempty" valid:"optional,uuidv4"`
	Sbi                  *Sbi                 `yaml:"sbi" valid:"required"`
	Metrics              *Metrics             `yaml:"metrics,omitempty" valid:"optional"`
	PFCP                 *PFCP                `yaml:"pfcp" valid:"required"`
	NrfUri               string               `yaml:"nrfUri" valid:"url,required"`
	NrfCertPem           string               `yaml:"nrfCertPem,omitempty" valid:"optional"`
	UserPlaneInformation UserPlaneInformation `yaml:"userplaneInformation" valid:"required"`
	ServiceNameList      []string             `yaml:"serviceNameList" valid:"required"`
	SNssaiInfo           []*SnssaiInfoItem    `yaml:"snssaiInfos" valid:"required"`
	ULCL                 bool                 `yaml:"ulcl" valid:"type(bool),optional"`
	PLMNList             []PlmnID             `yaml:"plmnList"  valid:"optional"`
	Locality             string               `yaml:"locality" valid:"type(string),optional"`
	UrrPeriod            uint16               `yaml:"urrPeriod,omitempty" valid:"optional"`
	UrrThreshold         uint64               `yaml:"urrThreshold,omitempty" valid:"optional"`
	T3591                *TimerValue          `yaml:"t3591" valid:"required"`
	T3592                *TimerValue          `yaml:"t3592" valid:"required"`
	NwInstFqdnEncoding   bool                 `yaml:"nwInstFqdnEncoding" valid:"type(bool),optional"`
	RequestedUnit        uint64               `yaml:"requestedUnit,omitempty" valid:"optional"`
	Charging             *Charging            `yaml:"charging,omitempty" valid:"optional"`
	// Fallback NRF (not PFCP) heartbeat interval in seconds, 1..3600; the NRF-assigned value wins.
	NfHeartBeatTimer int32 `yaml:"nfHeartBeatTimer,omitempty" valid:"optional,range(1|3600)"`
}

// Charging configures converged charging (Nchf) retries.
type Charging struct {
	// RetryBudget is how long a failed Charging Data Update/Release keeps being
	// retransmitted with the same invocation sequence number (TS 32.290 5.5.2)
	// before the SMF gives up on it and continues with a new sequence.
	// It MUST be larger than the CHF chargingRetryRetention (free5gc CHF default
	// 60s): while that retention runs, the CHF only accepts the same invocation
	// and answers every new sequence with 503. Write it with a unit, e.g. "70s".
	// Default: 70s.
	RetryBudget *time.Duration `yaml:"retryBudget,omitempty" valid:"optional"`
}

const (
	DefaultChargingRetryBudget = 70 * time.Second
	// The CHF rejects a retention below 10s; keep a margin above it.
	MinChargingRetryBudget = 15 * time.Second
	MaxChargingRetryBudget = 15 * time.Minute
)

func (c *Charging) validate() error {
	if c == nil || c.RetryBudget == nil {
		return nil
	}
	if budget := *c.RetryBudget; budget < MinChargingRetryBudget || budget > MaxChargingRetryBudget {
		return fmt.Errorf("charging.retryBudget %s must be between %s and %s and larger than the CHF "+
			"chargingRetryRetention; write it with a unit, e.g. \"70s\"",
			budget, MinChargingRetryBudget, MaxChargingRetryBudget)
	}
	return nil
}

type Logger struct {
	Enable       bool   `yaml:"enable" valid:"type(bool)"`
	Level        string `yaml:"level" valid:"required,in(trace|debug|info|warn|error|fatal|panic)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"type(bool)"`
}

func (c *Configuration) validate() (bool, error) {
	if c.SharedNfInstanceId != "" {
		if c.PFCP == nil || !c.PFCP.ActiveSetLease {
			return false, fmt.Errorf("sharedNfInstanceId requires pfcp.activeSetLease")
		}
		if err := uuid.Validate(c.SharedNfInstanceId); err != nil {
			return false, fmt.Errorf("invalid sharedNfInstanceId: %w", err)
		}
	}
	if c.NfInstanceId == "" {
		c.NfInstanceId = uuid.New().String()
	}

	if sbi := c.Sbi; sbi != nil {
		if result, err := sbi.validate(); err != nil {
			return result, err
		}
	}

	if c.Metrics != nil {
		if _, err := c.Metrics.validate(); err != nil {
			return false, err
		}

		if c.Sbi != nil && c.Metrics.Port == c.Sbi.Port && c.Sbi.BindingIPv4 == c.Metrics.BindingIPv4 {
			var errs govalidator.Errors
			err := fmt.Errorf("sbi and metrics bindings IPv4: %s and port: %d cannot be the same, "+
				"please provide at least another port for the metrics", c.Sbi.BindingIPv4, c.Sbi.Port)
			errs = append(errs, err)
			return false, error(errs)
		}
	}

	if pfcp := c.PFCP; pfcp != nil {
		if result, err := pfcp.validate(); err != nil {
			return result, err
		}
	}

	if userPlaneInformation := &c.UserPlaneInformation; userPlaneInformation != nil {
		if result, err := userPlaneInformation.validate(); err != nil {
			return result, err
		}
	}

	for index, serviceName := range c.ServiceNameList {
		switch serviceName {
		case "nsmf-pdusession":
		case "nsmf-event-exposure":
		case "nsmf-oam":
		case "nsmf-callback":
		default:
			err := errors.New("invalid serviceNameList[" + strconv.Itoa(index) + "]: " +
				serviceName + ", should be nsmf-pdusession, nsmf-event-exposure, nsmf-oam or nsmf-callback")
			return false, err
		}
	}

	for _, snssaiInfo := range c.SNssaiInfo {
		if result, err := snssaiInfo.Validate(); err != nil {
			return result, err
		}
	}

	if c.PLMNList != nil {
		for _, plmnId := range c.PLMNList {
			if result, err := plmnId.validate(); err != nil {
				return result, err
			}
		}
	}

	if t3591 := c.T3591; t3591 != nil {
		if result, err := t3591.validate(); err != nil {
			return result, err
		}
	}

	if t3592 := c.T3592; t3592 != nil {
		if result, err := t3592.validate(); err != nil {
			return result, err
		}
	}

	if err := c.Charging.validate(); err != nil {
		return false, err
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

type SnssaiInfoItem struct {
	SNssai   *models.Snssai       `yaml:"sNssai" valid:"required"`
	DnnInfos []*SnssaiDnnInfoItem `yaml:"dnnInfos" valid:"required"`
}

func (s *SnssaiInfoItem) Validate() (bool, error) {
	if snssai := s.SNssai; snssai != nil {
		if result := (snssai.Sst >= 0 && snssai.Sst <= 255); !result {
			err := errors.New("Invalid sNssai.Sst: " + strconv.Itoa(int(snssai.Sst)) + ", should be in range 0~255.")
			return false, err
		}

		if snssai.Sd != "" {
			if result := govalidator.StringMatches(snssai.Sd, "^[0-9A-Fa-f]{6}$"); !result {
				err := errors.New("Invalid sNssai.Sd: " + snssai.Sd +
					", should be 3 bytes hex string and in range 000000~FFFFFF.")
				return false, err
			}
		}
	}

	for _, dnnInfo := range s.DnnInfos {
		if result, err := dnnInfo.validate(); err != nil {
			return result, err
		}
	}
	result, err := govalidator.ValidateStruct(s)
	return result, appendInvalid(err)
}

type SnssaiDnnInfoItem struct {
	Dnn   string `yaml:"dnn" valid:"type(string),minstringlength(1),required"`
	DNS   *DNS   `yaml:"dns" valid:"required"`
	PCSCF *PCSCF `yaml:"pcscf,omitempty" valid:"optional"`
}

func (s *SnssaiDnnInfoItem) validate() (bool, error) {
	if dns := s.DNS; dns != nil {
		if result, err := dns.validate(); err != nil {
			return result, err
		}
	}

	if pcscf := s.PCSCF; pcscf != nil {
		if result, err := pcscf.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(s)
	return result, appendInvalid(err)
}

type Metrics struct {
	Enable      bool   `yaml:"enable" valid:"optional"`
	Scheme      string `yaml:"scheme" valid:"required,scheme"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty" valid:"required,host"` // IP used to run the server in the node.
	Port        int    `yaml:"port,omitempty" valid:"optional,port"`
	Tls         *Tls   `yaml:"tls,omitempty" valid:"optional"`
	Namespace   string `yaml:"namespace" valid:"optional"`
}

// This function is the mirror of the SBI one, I decided not to factor the code as it could in the future diverge.
// And it will reduce the cognitive overload when reading the function by not hiding the logic elsewhere.
func (m *Metrics) validate() (bool, error) {
	var errs govalidator.Errors

	if tls := m.Tls; tls != nil {
		if _, err := tls.validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := govalidator.ValidateStruct(m); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return false, error(errs)
	}
	return true, nil
}

// GetNfHeartBeatTimer returns the fallback NRF heartbeat interval in seconds.
func (c *Config) GetNfHeartBeatTimer() int32 {
	c.RLock()
	defer c.RUnlock()

	if c.Configuration != nil && c.Configuration.NfHeartBeatTimer > 0 {
		return c.Configuration.NfHeartBeatTimer
	}
	return nfheartbeat.DefaultTimer
}

func (c *Config) GetNfInstanceId() string {
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.SharedNfInstanceId != "" {
		return c.Configuration.SharedNfInstanceId
	}

	var nfInstanceId string

	logger.CfgLog.Debugf("Fetching nfInstanceId from env var \"%s\"", SmfDefaultNfInstanceIdEnvVar)

	if nfInstanceId = os.Getenv(SmfDefaultNfInstanceIdEnvVar); nfInstanceId == "" {
		logger.CfgLog.Debugf("No value found for \"%s\" env, fallback on config nfInstanceId : %s",
			SmfDefaultNfInstanceIdEnvVar, c.Configuration.NfInstanceId)
		return c.Configuration.NfInstanceId
	}

	if err := uuid.Validate(nfInstanceId); err != nil {
		logger.CfgLog.Errorf("Env var \"%s\" is not a valid uuid, "+
			"fallback on configuration nfInstanceId : %s", SmfDefaultNfInstanceIdEnvVar, c.Configuration.NfInstanceId)
		return c.Configuration.NfInstanceId
	}

	logger.CfgLog.Debugf("nfInstanceId from %s : %s", SmfDefaultNfInstanceIdEnvVar, nfInstanceId)

	return nfInstanceId
}

type Sbi struct {
	Scheme       string `yaml:"scheme" valid:"scheme,required"`
	Tls          *Tls   `yaml:"tls" valid:"optional"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty" valid:"host,optional"` // IP that is registered at NRF.
	// IPv6Addr string `yaml:"ipv6Addr,omitempty"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty" valid:"host,required"` // IP used to run the server in the node.
	Port        int    `yaml:"port,omitempty" valid:"port,optional"`
}

func (s *Sbi) validate() (bool, error) {
	govalidator.TagMap["scheme"] = govalidator.Validator(func(str string) bool {
		return str == "https" || str == "http"
	})

	if tls := s.Tls; tls != nil {
		if result, err := tls.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(s)
	return result, appendInvalid(err)
}

type Tls struct {
	Verify bool   `yaml:"verify,omitempty" valid:"type(bool)"`
	Pem    string `yaml:"pem,omitempty" valid:"type(string),minstringlength(1),required"`
	Key    string `yaml:"key,omitempty" valid:"type(string),minstringlength(1),required"`
}

func (t *Tls) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(t)
	return result, appendInvalid(err)
}

type PFCP struct {
	ListenAddr   string `yaml:"listenAddr,omitempty" valid:"host,required"`
	ExternalAddr string `yaml:"externalAddr,omitempty" valid:"host,required"`
	NodeID       string `yaml:"nodeID,omitempty" valid:"host,required"`
	// SMFSetID enables N4 takeover between members using a shared context store.
	SMFSetID string `yaml:"smfSetId,omitempty" valid:"optional"`
	// An omitted association mode preserves the existing MPAS behavior.
	AssociationMode   string           `yaml:"associationMode,omitempty"`
	SSETStandby       bool             `yaml:"ssetStandby,omitempty"`
	SSETPeerAddresses []string         `yaml:"ssetPeerAddresses,omitempty"`
	ActiveSetLease    bool             `yaml:"activeSetLease,omitempty"`
	ActiveSetTimers   *ActiveSetTimers `yaml:"activeSetTimers,omitempty" valid:"-"`
	// EagerTakeover restores the previous active SMF's sessions right after promotion.
	EagerTakeover *EagerTakeover `yaml:"eagerTakeover,omitempty" valid:"-"`
	// SharedN4VIPInterface is the interface where the VIP owner installs ListenAddr.
	SharedN4VIPInterface string `yaml:"sharedN4VIPInterface,omitempty"`
	// N4VIPAgent lets the active member install the shared N4 VIP through a
	// pod-local agent instead of waiting for an external controller.
	N4VIPAgent *N4VIPAgent `yaml:"n4VIPAgent,omitempty" valid:"-"`
	// ActiveSetEndpointSlice makes the active member publish itself as the sole
	// endpoint of a selectorless SBI Service.
	ActiveSetEndpointSlice *ActiveSetEndpointSlice `yaml:"activeSetEndpointSlice,omitempty" valid:"-"`
	// TakeoverEnterpriseID enables recovery after an uncertain fenced N4 send.
	TakeoverEnterpriseID          uint16 `yaml:"takeoverEnterpriseId,omitempty" valid:"optional"`
	DispatchWorkerCount           uint16 `yaml:"dispatchWorkerCount,omitempty" valid:"optional"`
	AssociationReleaseWorkerCount uint16 `yaml:"associationReleaseWorkerCount,omitempty" valid:"optional"`
	// interval at which PFCP Association Setup error messages are output.
	AssocFailAlertInterval time.Duration `yaml:"assocFailAlertInterval,omitempty" valid:"type(time.Duration),optional"`
	AssocFailRetryInterval time.Duration `yaml:"assocFailRetryInterval,omitempty" valid:"type(time.Duration),optional"`
	HeartbeatInterval      time.Duration `yaml:"heartbeatInterval,omitempty" valid:"type(time.Duration),optional"`
}

type ActiveSetTimers struct {
	LeaseDuration time.Duration `yaml:"leaseDuration"`
	RenewDeadline time.Duration `yaml:"renewDeadline"`
	RetryPeriod   time.Duration `yaml:"retryPeriod"`
}

// EagerTakeover opts in to bulk SM context takeover after SMF Set promotion.
type EagerTakeover struct {
	Enabled bool `yaml:"enabled"`
	// Concurrency bounds simultaneous takeovers; zero selects the default.
	Concurrency int `yaml:"concurrency,omitempty"`
}

// N4VIPAgent configures the pod-local agent that owns the shared N4 VIP.
type N4VIPAgent struct {
	// Socket is the agent's Unix socket in a volume shared by both containers.
	Socket string `yaml:"socket"`
}

// ActiveSetEndpointSlice names the selectorless SBI Service and the
// EndpointSlice the active member writes. Name defaults to "<service>-active".
type ActiveSetEndpointSlice struct {
	Service string `yaml:"service"`
	Name    string `yaml:"name,omitempty"`
}

// SliceName returns the EndpointSlice name.
func (e *ActiveSetEndpointSlice) SliceName() string {
	if e.Name != "" {
		return e.Name
	}
	return e.Service + "-active"
}

const (
	EagerTakeoverDefaultConcurrency = 16
	EagerTakeoverMaxConcurrency     = 256
)

// EagerTakeoverEnabled reports whether the promoted SMF restores sessions in bulk.
func (p *PFCP) EagerTakeoverEnabled() bool {
	return p != nil && p.EagerTakeover != nil && p.EagerTakeover.Enabled
}

// EagerTakeoverConcurrency returns the configured worker count or the default.
func (p *PFCP) EagerTakeoverConcurrency() int {
	if p == nil || p.EagerTakeover == nil || p.EagerTakeover.Concurrency == 0 {
		return EagerTakeoverDefaultConcurrency
	}
	return p.EagerTakeover.Concurrency
}

func (p *PFCP) SetLeaseTimers() ActiveSetTimers {
	if p.ActiveSetTimers != nil {
		return *p.ActiveSetTimers
	}
	return ActiveSetTimers{LeaseDuration: 15 * time.Second, RenewDeadline: 10 * time.Second, RetryPeriod: 2 * time.Second}
}

func (p *PFCP) UsesSSET() bool {
	return p != nil && p.AssociationMode == "sset"
}

func (p *PFCP) AssociationNodeID() string {
	if p.UsesSSET() {
		return strings.ToLower(p.SMFSetID)
	}
	return p.NodeID
}

const (
	PfcpDefaultRetransTimeout            = 3 * time.Second
	PfcpDefaultMaxRetrans                = uint8(3)
	PfcpDefaultDispatchWorkers           = 64
	PfcpMaximumDispatchWorkers           = 1024
	PfcpDefaultAssociationReleaseWorkers = 4
	PfcpMaximumAssociationReleaseWorkers = 64
)

// GetPfcpRetransTimer returns the transport defaults used for PFCP requests.
// Keeping the values behind Config allows a future configuration field to be
// added without coupling the PFCP transaction implementation to constants.
func (c *Config) GetPfcpRetransTimer() (time.Duration, uint8) {
	return PfcpDefaultRetransTimeout, PfcpDefaultMaxRetrans
}

// GetPfcpDispatchWorkerCount returns the configured bounded PFCP request
// concurrency. Zero means that the field was omitted and selects the default.
func (c *Config) GetPfcpDispatchWorkerCount() int {
	if c == nil || c.Configuration == nil || c.Configuration.PFCP == nil {
		return PfcpDefaultDispatchWorkers
	}
	workers := int(c.Configuration.PFCP.DispatchWorkerCount)
	if workers == 0 || workers > PfcpMaximumDispatchWorkers {
		return PfcpDefaultDispatchWorkers
	}
	return workers
}

// GetPfcpAssociationReleaseWorkerCount returns the maximum number of PFCP
// Session Deletion requests one Association Release may execute concurrently.
func (c *Config) GetPfcpAssociationReleaseWorkerCount() int {
	if c == nil || c.Configuration == nil || c.Configuration.PFCP == nil {
		return PfcpDefaultAssociationReleaseWorkers
	}
	workers := int(c.Configuration.PFCP.AssociationReleaseWorkerCount)
	if workers == 0 || workers > PfcpMaximumAssociationReleaseWorkers {
		return PfcpDefaultAssociationReleaseWorkers
	}
	return workers
}

func (p *PFCP) validate() (bool, error) {
	if p.ActiveSetTimers != nil {
		timers := p.SetLeaseTimers()
		if !p.ActiveSetLease || timers.LeaseDuration < time.Second || timers.LeaseDuration%time.Second != 0 ||
			timers.LeaseDuration > (1<<31-1)*time.Second || timers.LeaseDuration <= timers.RenewDeadline ||
			timers.RetryPeriod <= 0 || float64(timers.RenewDeadline) <= 1.2*float64(timers.RetryPeriod) {
			return false, fmt.Errorf("pfcp.activeSetTimers requires activeSetLease, a whole-second leaseDuration greater than renewDeadline, and renewDeadline greater than 1.2 times a positive retryPeriod")
		}
	}
	if e := p.EagerTakeover; e != nil {
		if e.Concurrency < 0 || e.Concurrency > EagerTakeoverMaxConcurrency {
			return false, fmt.Errorf("pfcp.eagerTakeover.concurrency must be between 1 and %d when set",
				EagerTakeoverMaxConcurrency)
		}
		if e.Enabled && (!p.ActiveSetLease || p.SMFSetID == "") {
			return false, fmt.Errorf("pfcp.eagerTakeover requires activeSetLease and pfcp.smfSetId")
		}
	}
	if p.SharedN4VIPInterface != "" {
		if !p.ActiveSetLease || len(p.SSETPeerAddresses) != 0 {
			return false, fmt.Errorf("pfcp.sharedN4VIPInterface requires activeSetLease without alternative SMF addresses")
		}
		ip := net.ParseIP(p.ListenAddr)
		if ip.To4() == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) ||
			!ip.Equal(net.ParseIP(p.ExternalAddr)) {
			return false, fmt.Errorf("pfcp.sharedN4VIPInterface requires the same IPv4 VIP in listenAddr and externalAddr")
		}
	}
	if a := p.N4VIPAgent; a != nil {
		// Without the external controller, nothing proves that the previous
		// active stopped before this member installs the VIP. The UPF must
		// therefore enforce the ownership generation on every session write.
		if p.SharedN4VIPInterface == "" || p.TakeoverEnterpriseID == 0 {
			return false, fmt.Errorf("pfcp.n4VIPAgent requires sharedN4VIPInterface and takeoverEnterpriseId")
		}
		if !filepath.IsAbs(a.Socket) {
			return false, fmt.Errorf("pfcp.n4VIPAgent.socket must be an absolute path")
		}
	}
	if e := p.ActiveSetEndpointSlice; e != nil {
		if !p.ActiveSetLease || !govalidator.IsDNSName(e.Service) || !govalidator.IsDNSName(e.SliceName()) ||
			len(e.SliceName()) > 253 {
			return false, fmt.Errorf("pfcp.activeSetEndpointSlice requires activeSetLease and DNS names for service and name")
		}
	}
	if p.ActiveSetLease && (!p.UsesSSET() || p.SSETStandby) {
		return false, fmt.Errorf("pfcp.activeSetLease requires associationMode: sset with no static ssetStandby role")
	}
	switch p.AssociationMode {
	case "", "mpas":
		if p.SSETStandby || len(p.SSETPeerAddresses) != 0 {
			return false, fmt.Errorf("pfcp.ssetStandby and pfcp.ssetPeerAddresses require associationMode: sset")
		}
	case "sset":
		if p.SMFSetID == "" {
			return false, fmt.Errorf("pfcp.associationMode: sset requires pfcp.smfSetId")
		}
		for _, address := range p.SSETPeerAddresses {
			ip := net.ParseIP(address)
			if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
				return false, fmt.Errorf("invalid pfcp.ssetPeerAddresses IP address %q", address)
			}
		}
	default:
		return false, fmt.Errorf("pfcp.associationMode must be mpas or sset")
	}
	if p.TakeoverEnterpriseID == 10415 || (p.TakeoverEnterpriseID != 0 && p.SMFSetID == "") {
		return false, fmt.Errorf("pfcp.takeoverEnterpriseId requires a non-3GPP enterprise ID and pfcp.smfSetId")
	}
	if p.SMFSetID != "" && (!govalidator.IsDNSName(p.SMFSetID) ||
		!strings.Contains(p.SMFSetID, ".") || strings.HasSuffix(p.SMFSetID, ".") ||
		net.ParseIP(p.SMFSetID) != nil || len(p.SMFSetID) > 253) {
		return false, fmt.Errorf("pfcp.smfSetId must be an SMF Set FQDN")
	}
	if p.DispatchWorkerCount > PfcpMaximumDispatchWorkers {
		return false, fmt.Errorf("pfcp.dispatchWorkerCount must be between 1 and %d when set",
			PfcpMaximumDispatchWorkers)
	}
	if p.AssociationReleaseWorkerCount > PfcpMaximumAssociationReleaseWorkers {
		return false, fmt.Errorf("pfcp.associationReleaseWorkerCount must be between 1 and %d when set",
			PfcpMaximumAssociationReleaseWorkers)
	}
	result, err := govalidator.ValidateStruct(p)
	return result, appendInvalid(err)
}

type DNS struct {
	IPv4Addr string `yaml:"ipv4,omitempty" valid:"ipv4,required"`
	IPv6Addr string `yaml:"ipv6,omitempty" valid:"ipv6,optional"`
}

func (d *DNS) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(d)
	return result, appendInvalid(err)
}

type PCSCF struct {
	IPv4Addr string `yaml:"ipv4,omitempty" valid:"ipv4,required"`
}

func (p *PCSCF) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(p)
	return result, appendInvalid(err)
}

type Path struct {
	DestinationIP   string   `yaml:"DestinationIP,omitempty" valid:"ipv4,required"`
	DestinationPort string   `yaml:"DestinationPort,omitempty" valid:"port,optional"`
	UPF             []string `yaml:"UPF,omitempty" valid:"required"`
}

func (p *Path) validate() (bool, error) {
	for _, upf := range p.UPF {
		if result := len(upf); result == 0 {
			err := errors.New("Invalid UPF: " + upf + ", should not be empty")
			return false, err
		}
	}

	result, err := govalidator.ValidateStruct(p)
	return result, appendInvalid(err)
}

type UERoutingInfo struct {
	Members       []string       `yaml:"members" valid:"required"`
	AN            string         `yaml:"AN,omitempty" valid:"ipv4,optional"`
	PathList      []Path         `yaml:"PathList,omitempty" valid:"optional"`
	Topology      []UPLink       `yaml:"topology" valid:"required"`
	SpecificPaths []SpecificPath `yaml:"specificPath,omitempty" valid:"optional"`
}

func (u *UERoutingInfo) validate() (bool, error) {
	for _, member := range u.Members {
		if result := govalidator.StringMatches(member, "imsi-[0-9]{5,15}$"); !result {
			err := errors.New("Invalid member (SUPI): " + member)
			return false, err
		}
	}

	for _, path := range u.PathList {
		if result, err := path.validate(); err != nil {
			return result, err
		}
	}

	for _, link := range u.Topology {
		if result, err := link.validate(); err != nil {
			return result, err
		}
	}

	for _, path := range u.SpecificPaths {
		if result, err := path.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(u)
	return result, appendInvalid(err)
}

// RouteProfID is string providing a Route Profile identifier.
type RouteProfID string

// RouteProfile maintains the mapping between RouteProfileID and ForwardingPolicyID of UPF
type RouteProfile struct {
	// Forwarding Policy ID of the route profile
	ForwardingPolicyID string `yaml:"forwardingPolicyID,omitempty" valid:"type(string),stringlength(1|255),required"`
}

func (r *RouteProfile) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(r)
	return result, appendInvalid(err)
}

// PfdContent represents the flow of the application
type PfdContent struct {
	// Identifies a PFD of an application identifier.
	PfdID string `yaml:"pfdID,omitempty" valid:"type(string),minstringlength(1),required"`
	// Represents a 3-tuple with protocol, server ip and server port for
	// UL/DL application traffic.
	FlowDescriptions []string `yaml:"flowDescriptions,omitempty" valid:"optional"`
	// Indicates a URL or a regular expression which is used to match the
	// significant parts of the URL.
	Urls []string `yaml:"urls,omitempty" valid:"optional"`
	// Indicates an FQDN or a regular expression as a domain name matching
	// criteria.
	DomainNames []string `yaml:"domainNames,omitempty" valid:"optional"`
}

func (p *PfdContent) validate() (bool, error) {
	for _, flowDescription := range p.FlowDescriptions {
		if result := len(flowDescription) > 0; !result {
			err := errors.New("Invalid FlowDescription: " + flowDescription + ", should not be empty.")
			return false, err
		}
	}

	for _, url := range p.Urls {
		if result := govalidator.IsURL(url); !result {
			err := errors.New("Invalid Url: " + url + ", should be url.")
			return false, err
		}
	}

	for _, domainName := range p.DomainNames {
		if result := govalidator.IsDNSName(domainName); !result {
			err := errors.New("Invalid DomainName: " + domainName + ", should be domainName.")
			return false, err
		}
	}

	result, err := govalidator.ValidateStruct(p)
	return result, appendInvalid(err)
}

// PfdDataForApp represents the PFDs for an application identifier
type PfdDataForApp struct {
	// Identifier of an application.
	AppID string `yaml:"applicationId" valid:"type(string),minstringlength(1),required"`
	// PFDs for the application identifier.
	Pfds []PfdContent `yaml:"pfds" valid:"required"`
	// Caching time for an application identifier.
	CachingTime *time.Time `yaml:"cachingTime,omitempty" valid:"optional"`
}

func (p *PfdDataForApp) validate() (bool, error) {
	for _, pfd := range p.Pfds {
		if result, err := pfd.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(p)
	return result, appendInvalid(err)
}

type RoutingConfig struct {
	Info          *Info                        `yaml:"info" valid:"required"`
	UERoutingInfo map[string]UERoutingInfo     `yaml:"ueRoutingInfo" valid:"optional"`
	RouteProf     map[RouteProfID]RouteProfile `yaml:"routeProfile,omitempty" valid:"optional"`
	PfdDatas      []*PfdDataForApp             `yaml:"pfdDataForApp,omitempty" valid:"optional"`
	sync.RWMutex
}

func (r *RoutingConfig) Validate() (bool, error) {
	if info := r.Info; info != nil {
		if result, err := info.validate(); err != nil {
			return result, err
		}
	}

	for _, ueRoutingInfo := range r.UERoutingInfo {
		if result, err := ueRoutingInfo.validate(); err != nil {
			return result, err
		}
	}

	for _, routeProf := range r.RouteProf {
		if result, err := routeProf.validate(); err != nil {
			return result, err
		}
	}

	for _, pfdData := range r.PfdDatas {
		if result, err := pfdData.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(r)
	return result, appendInvalid(err)
}

// UserPlaneInformation describe core network userplane information
type UserPlaneInformation struct {
	UPNodes map[string]*UPNode `json:"upNodes" yaml:"upNodes" valid:"required"`
	Links   []*UPLink          `json:"links" yaml:"links" valid:"required"`
}

func (u *UserPlaneInformation) validate() (bool, error) {
	for _, upNode := range u.UPNodes {
		if result, err := upNode.validate(); err != nil {
			return result, err
		}
	}

	for _, link := range u.Links {
		if result, err := link.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(u)
	return result, appendInvalid(err)
}

// UPNode represent the user plane node
type UPNode struct {
	Type                 string                  `json:"type" yaml:"type" valid:"upNodeType,required"`
	NodeID               string                  `json:"nodeID" yaml:"nodeID" valid:"host,optional"`
	Addr                 string                  `json:"addr" yaml:"addr" valid:"host,optional"`
	ANIP                 string                  `json:"anIP" yaml:"anIP" valid:"host,optional"`
	Dnn                  string                  `json:"dnn" yaml:"dnn" valid:"type(string),minstringlength(1),optional"`
	NupfEeApiRoot        string                  `json:"nupfEeApiRoot,omitempty" yaml:"nupfEeApiRoot,omitempty"`
	SNssaiInfos          []*SnssaiUpfInfoItem    `json:"sNssaiUpfInfos" yaml:"sNssaiUpfInfos,omitempty" valid:"optional"`
	InterfaceUpfInfoList []*InterfaceUpfInfoItem `json:"interfaces" yaml:"interfaces,omitempty" valid:"optional"`
}

func (u *UPNode) validate() (bool, error) {
	govalidator.TagMap["upNodeType"] = govalidator.Validator(func(str string) bool {
		return str == "AN" || str == "UPF"
	})
	if u.NupfEeApiRoot != "" {
		if u.Type != "UPF" {
			return false, errors.New("nupfEeApiRoot is only valid for a UPF node")
		}

		normalized, err := normalizeNupfEeApiRoot(u.NupfEeApiRoot)
		if err != nil {
			return false, err
		}
		u.NupfEeApiRoot = normalized
	}

	for _, snssaiInfo := range u.SNssaiInfos {
		if result, err := snssaiInfo.Validate(); err != nil {
			return result, err
		}
	}

	n3IfsNum := 0
	n9IfsNum := 0
	for _, interfaceUpfInfo := range u.InterfaceUpfInfoList {
		if result, err := interfaceUpfInfo.validate(); err != nil {
			return result, err
		}
		if interfaceUpfInfo.InterfaceType == "N3" {
			n3IfsNum++
		}

		if interfaceUpfInfo.InterfaceType == "N9" {
			n9IfsNum++
		}

		if n3IfsNum > 1 || n9IfsNum > 1 {
			return false, fmt.Errorf(
				"not support multiple InterfaceUpfInfo for the same type: N3 number(%d), N9 number(%d)",
				n3IfsNum, n9IfsNum)
		}
	}
	result, err := govalidator.ValidateStruct(u)
	return result, appendInvalid(err)
}

func normalizeNupfEeApiRoot(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", fmt.Errorf("invalid nupfEeApiRoot")
	}

	if strings.Contains(parsed.Path, "/nupf-ee/v1") || strings.Contains(parsed.Path, "/ee-subscriptions") {
		return "", fmt.Errorf("nupfEeApiRoot must not include the Nupf Event Exposure service path")
	}

	return strings.TrimRight(raw, "/"), nil
}

type InterfaceUpfInfoItem struct {
	InterfaceType    models.Nrf_NFMgmt_UPInterfaceType `json:"interfaceType" yaml:"interfaceType" valid:"required"`
	Endpoints        []string                          `json:"endpoints" yaml:"endpoints" valid:"required"`
	NetworkInstances []string                          `json:"networkInstances" yaml:"networkInstances" valid:"required"`
}

func (i *InterfaceUpfInfoItem) validate() (bool, error) {
	interfaceType := i.InterfaceType
	if result := (interfaceType == "N3" || interfaceType == "N9"); !result {
		err := errors.New("Invalid interfaceType: " + string(interfaceType) + ", should be N3 or N9.")
		return false, err
	}

	for _, endpoint := range i.Endpoints {
		if result := govalidator.IsHost(endpoint); !result {
			err := errors.New("Invalid endpoint:" + endpoint + ", should be IPv4.")
			return false, err
		}
	}

	result, err := govalidator.ValidateStruct(i)
	return result, appendInvalid(err)
}

type SnssaiUpfInfoItem struct {
	SNssai         *models.Snssai    `json:"sNssai" yaml:"sNssai" valid:"required"`
	DnnUpfInfoList []*DnnUpfInfoItem `json:"dnnUpfInfoList" yaml:"dnnUpfInfoList" valid:"required"`
}

func (s *SnssaiUpfInfoItem) Validate() (bool, error) {
	if s.SNssai != nil {
		if result := (s.SNssai.Sst >= 0 && s.SNssai.Sst <= 255); !result {
			err := errors.New("Invalid sNssai.Sst: " + strconv.Itoa(int(s.SNssai.Sst)) + ", should be in range 0~255.")
			return false, err
		}

		if s.SNssai.Sd != "" {
			if result := govalidator.StringMatches(s.SNssai.Sd, "^[0-9A-Fa-f]{6}$"); !result {
				err := errors.New("Invalid sNssai.Sd: " + s.SNssai.Sd +
					", should be 3 bytes hex string and in range 000000~FFFFFF.")
				return false, err
			}
		}
	}

	for _, dnnInfo := range s.DnnUpfInfoList {
		if result, err := dnnInfo.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(s)
	return result, appendInvalid(err)
}

type DnnUpfInfoItem struct {
	Dnn             string                  `json:"dnn" yaml:"dnn" valid:"required"`
	DnaiList        []string                `json:"dnaiList" yaml:"dnaiList" valid:"optional"`
	PduSessionTypes []models.PduSessionType `json:"pduSessionTypes" yaml:"pduSessionTypes" valid:"optional"`
	Pools           []*UEIPPool             `json:"pools" yaml:"pools" valid:"optional"`
	StaticPools     []*UEIPPool             `json:"staticPools" yaml:"staticPools" valid:"optional"`
}

func (d *DnnUpfInfoItem) validate() (bool, error) {
	if result := len(d.Dnn); result == 0 {
		err := errors.New("Invalid DnnUpfInfoItem.dnn: " + d.Dnn + ", should not be empty.")
		return false, err
	}

	for _, pool := range d.Pools {
		if result, err := pool.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(d)
	return result, appendInvalid(err)
}

type UPLink struct {
	A string `json:"A" yaml:"A" valid:"required"`
	B string `json:"B" yaml:"B" valid:"required"`
}

func (u *UPLink) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(u)
	return result, appendInvalid(err)
}

func appendInvalid(err error) error {
	var errs govalidator.Errors

	if err == nil {
		return nil
	}

	es := err.(govalidator.Errors).Errors()
	for _, e := range es {
		errs = append(errs, fmt.Errorf("invalid %w", e))
	}

	return error(errs)
}

type UEIPPool struct {
	Cidr string `yaml:"cidr" valid:"cidr,required"`
}

func (u *UEIPPool) validate() (bool, error) {
	govalidator.TagMap["cidr"] = govalidator.Validator(func(str string) bool {
		isCIDR := govalidator.IsCIDR(str)
		return isCIDR
	})

	result, err := govalidator.ValidateStruct(u)
	return result, appendInvalid(err)
}

type SpecificPath struct {
	DestinationIP   string   `yaml:"dest,omitempty" valid:"cidr,required"`
	DestinationPort string   `yaml:"DestinationPort,omitempty" valid:"port,optional"`
	Path            []string `yaml:"path" valid:"required"`
}

func (p *SpecificPath) validate() (bool, error) {
	govalidator.TagMap["cidr"] = govalidator.Validator(func(str string) bool {
		isCIDR := govalidator.IsCIDR(str)
		return isCIDR
	})

	for _, upf := range p.Path {
		if result := len(upf); result == 0 {
			err := errors.New("Invalid UPF: " + upf + ", should not be empty")
			return false, err
		}
	}

	result, err := govalidator.ValidateStruct(p)
	return result, appendInvalid(err)
}

type PlmnID struct {
	Mcc string `yaml:"mcc"`
	Mnc string `yaml:"mnc"`
}

func (p *PlmnID) validate() (bool, error) {
	mcc := p.Mcc
	if result := govalidator.StringMatches(mcc, "^[0-9]{3}$"); !result {
		err := fmt.Errorf("invalid mcc: %s, should be a 3-digit number", mcc)
		return false, err
	}

	mnc := p.Mnc
	if result := govalidator.StringMatches(mnc, "^[0-9]{2,3}$"); !result {
		err := fmt.Errorf("invalid mnc: %s, should be a 2 or 3-digit number", mnc)
		return false, err
	}
	return true, nil
}

type TimerValue struct {
	Enable        bool          `yaml:"enable" valid:"type(bool)"`
	ExpireTime    time.Duration `yaml:"expireTime" valid:"type(time.Duration)"`
	MaxRetryTimes int           `yaml:"maxRetryTimes,omitempty" valid:"type(int)"`
}

func (t *TimerValue) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(t)
	return result, err
}

func (c *Config) GetVersion() string {
	c.RLock()
	defer c.RUnlock()

	if c.Info.Version != "" {
		return c.Info.Version
	}
	return ""
}

func (r *RoutingConfig) GetVersion() string {
	r.RLock()
	defer r.RUnlock()

	if r.Info != nil && r.Info.Version != "" {
		return r.Info.Version
	}
	return ""
}

func (c *Config) SetLogEnable(enable bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Enable: enable,
			Level:  "info",
		}
	} else {
		c.Logger.Enable = enable
	}
}

func (c *Config) SetLogLevel(level string) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level: level,
		}
	} else {
		c.Logger.Level = level
	}
}

func (c *Config) SetLogReportCaller(reportCaller bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level:        "info",
			ReportCaller: reportCaller,
		}
	} else {
		c.Logger.ReportCaller = reportCaller
	}
}

func (c *Config) GetLogEnable() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.Enable
}

func (c *Config) GetLogLevel() string {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return "info"
	}
	return c.Logger.Level
}

func (c *Config) GetLogReportCaller() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.ReportCaller
}

func (c *Config) AreMetricsEnabled() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil {
		return c.Configuration.Metrics.Enable
	}
	return SmfMetricsDefaultEnabled
}

func (c *Config) GetMetricsScheme() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Scheme != "" {
		return c.Configuration.Metrics.Scheme
	}
	return SmfMetricsDefaultScheme
}

func (c *Config) GetMetricsPort() int {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Port != 0 {
		return c.Configuration.Metrics.Port
	}
	return SmfMetricsDefaultPort
}

func (c *Config) GetMetricsBindingIP() string {
	c.RLock()
	defer c.RUnlock()
	bindIP := "0.0.0.0"

	if c.Configuration == nil || c.Configuration.Metrics == nil {
		return bindIP
	}

	if c.Configuration.Metrics.BindingIPv4 != "" {
		if bindIP = os.Getenv(c.Configuration.Metrics.BindingIPv4); bindIP != "" {
			logger.CfgLog.Infof("Parsing ServerIPv4 [%s] from ENV Variable", bindIP)
		} else {
			bindIP = c.Configuration.Metrics.BindingIPv4
		}
	}
	return bindIP
}

func (c *Config) GetMetricsBindingAddr() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetMetricsBindingIP() + ":" + strconv.Itoa(c.GetMetricsPort())
}

func (c *Config) GetMetricsCertPemPath() string {
	// We can see if there is a benefit to factor this tls key/pem with the sbi ones
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Tls != nil {
		return c.Configuration.Metrics.Tls.Pem
	}
	return ""
}

func (c *Config) GetMetricsCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Tls != nil {
		return c.Configuration.Metrics.Tls.Key
	}
	return ""
}

func (c *Config) GetMetricsNamespace() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Namespace != "" {
		return c.Configuration.Metrics.Namespace
	}
	return SmfMetricsDefaultNamespace
}

func (c *Config) GetSbiScheme() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Scheme != "" {
		return c.Configuration.Sbi.Scheme
	}
	return SmfSbiDefaultScheme
}

func (c *Config) GetCertPemPath() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Tls.Pem
}

func (c *Config) GetCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Tls.Key
}

// GetChargingRetryBudget returns how long a charging request is retransmitted
// with its original invocation sequence. See Charging.RetryBudget.
func (c *Config) GetChargingRetryBudget() time.Duration {
	if c == nil {
		return DefaultChargingRetryBudget
	}
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.Charging == nil || c.Configuration.Charging.RetryBudget == nil {
		return DefaultChargingRetryBudget
	}
	return *c.Configuration.Charging.RetryBudget
}

// GetIdleTimeout returns the HTTP server idle timeout. Omitted values preserve
// the previous 1ms timeout; an explicit zero disables the timeout.
func (c *Config) GetIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.IdleTimeout == nil {
		return time.Millisecond
	}
	return *c.Configuration.IdleTimeout
}

// GetReadIdleTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetReadIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.ReadIdleTimeout == nil {
		return time.Second
	}
	return *c.Configuration.ReadIdleTimeout
}

// GetPingTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetPingTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.PingTimeout == nil {
		return 2 * time.Second
	}
	return *c.Configuration.PingTimeout
}

// GetTLSVerify controls outgoing SBI server certificate verification.
// Configuration is read before traffic starts; omitted verify retains false.
func (c *Config) GetTLSVerify() bool {
	if c == nil {
		return false
	}
	c.RLock()
	defer c.RUnlock()
	return c.Configuration != nil && c.Configuration.Sbi != nil &&
		c.Configuration.Sbi.Tls != nil && c.Configuration.Sbi.Tls.Verify
}
