package service

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/nrf/NFMgmt"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/internal/logger"
	"github.com/free5gc/smf/internal/sbi"
	"github.com/free5gc/smf/internal/sbi/consumer"
	"github.com/free5gc/smf/internal/sbi/processor"
	"github.com/free5gc/smf/pkg/app"
	"github.com/free5gc/smf/pkg/factory"
	"github.com/free5gc/util/metrics"
	"github.com/free5gc/util/metrics/utils"
)

type SmfAppInterface interface {
	app.App

	Consumer() *consumer.Consumer
	Processor() *processor.Processor
}

var SMF SmfAppInterface

type SmfApp struct {
	SmfAppInterface

	cfg    *factory.Config
	smfCtx *smf_context.SMFContext
	ctx    context.Context
	cancel context.CancelFunc

	sbiServer     *sbi.Server
	metricsServer *metrics.Server
	consumer      *consumer.Consumer
	processor     *processor.Processor
	wg            sync.WaitGroup

	pfcpStart           func(*SmfApp) error
	pfcpTerminate       func()
	closeSMContextStore func() error
	setLease            *activeSetLease
	n4Agent             *n4VIPAgent
	endpointSlice       *activeEndpointSlice
}

func GetApp() SmfAppInterface {
	return SMF
}

func NewApp(
	ctx context.Context, cfg *factory.Config, tlsKeyLogPath string,
	pfcpStart func(*SmfApp) error, pfcpTerminate func(),
) (*SmfApp, error) {
	if err := openapi.ConfigureHTTP2Clients(
		cfg.GetReadIdleTimeout(), cfg.GetPingTimeout(), cfg.GetTLSVerify(),
	); err != nil {
		return nil, err
	}
	smf_context.Init(cfg)
	smf := &SmfApp{
		cfg:           cfg,
		wg:            sync.WaitGroup{},
		pfcpStart:     pfcpStart,
		pfcpTerminate: pfcpTerminate,
		smfCtx:        smf_context.GetSelf(),
	}
	smf.SetLogEnable(cfg.GetLogEnable())
	smf.SetLogLevel(cfg.GetLogLevel())
	smf.SetReportCaller(cfg.GetLogReportCaller())

	// Initialize consumer
	consumer, err := consumer.NewConsumer(smf)
	if err != nil {
		return nil, err
	}
	smf.consumer = consumer

	// Initialize processor
	processor, err := processor.NewProcessor(smf)
	if err != nil {
		return nil, err
	}
	smf.processor = processor

	// TODO: Initialize sbi server
	sbiServer, err := sbi.NewServer(smf, tlsKeyLogPath)
	if err != nil {
		return nil, err
	}
	smf.sbiServer = sbiServer

	features := map[utils.MetricTypeEnabled]bool{utils.SBI: true}
	customMetrics := make(map[utils.MetricTypeEnabled][]prometheus.Collector)
	if cfg.AreMetricsEnabled() {
		if smf.metricsServer, err = metrics.NewServer(
			getInitMetrics(cfg, features, customMetrics), tlsKeyLogPath, logger.InitLog, cfg.GetIdleTimeout(),
		); err != nil {
			return nil, err
		}
	}

	if uri := os.Getenv("SMF_CONTEXT_MONGODB_URI"); uri != "" {
		database := os.Getenv("SMF_CONTEXT_MONGODB_DATABASE")
		if database == "" {
			database = "free5gc"
		}
		smf.closeSMContextStore, err = smf.processor.ConnectSMContextStore(ctx, uri, database)
		if err != nil {
			return nil, err
		}
	}
	smf.ctx, smf.cancel = context.WithCancel(ctx)
	if cfg.Configuration.PFCP != nil && cfg.Configuration.PFCP.SMFSetID != "" {
		if err := smf.processor.EnableSMContextTakeover(smf.ctx, cfg.Configuration.PFCP.SMFSetID,
			cfg.Configuration.PFCP.TakeoverEnterpriseID); err != nil {
			smf.cancel()
			if smf.closeSMContextStore != nil {
				_ = smf.closeSMContextStore()
			}
			return nil, err
		}
	}

	if pfcp := cfg.Configuration.PFCP; pfcp != nil && pfcp.ActiveSetLease {
		smf.setLease, err = newActiveSetLease(pfcp)
		if err == nil && len(smf.smfCtx.UserPlaneInformation.UPFs) == 0 {
			err = fmt.Errorf("pfcp.activeSetLease requires a configured UPF")
		}
		if err == nil && pfcp.ActiveSetEndpointSlice != nil {
			namespace, _ := smf.setLease.leaseMeta()
			smf.endpointSlice, err = newActiveEndpointSlice(namespace, pfcp.ActiveSetEndpointSlice)
		}
		if err != nil {
			smf.cancel()
			if smf.closeSMContextStore != nil {
				_ = smf.closeSMContextStore()
			}
			return nil, err
		}
	}

	SMF = smf

	return smf, nil
}

func getInitMetrics(
	cfg *factory.Config,
	features map[utils.MetricTypeEnabled]bool,
	customMetrics map[utils.MetricTypeEnabled][]prometheus.Collector,
) metrics.InitMetrics {
	metricsInfo := metrics.Metrics{
		BindingIPv4: cfg.GetMetricsBindingAddr(),
		Scheme:      cfg.GetMetricsScheme(),
		Namespace:   cfg.GetMetricsNamespace(),
		Port:        cfg.GetMetricsPort(),
		Tls: metrics.Tls{
			Key: cfg.GetMetricsCertKeyPath(),
			Pem: cfg.GetMetricsCertPemPath(),
		},
	}

	return metrics.NewInitMetrics(metricsInfo, "smf", features, customMetrics)
}

func (a *SmfApp) Config() *factory.Config {
	return a.cfg
}

func (a *SmfApp) Context() *smf_context.SMFContext {
	return a.smfCtx
}

func (a *SmfApp) CancelContext() context.Context {
	return a.ctx
}

func (a *SmfApp) Consumer() *consumer.Consumer {
	return a.consumer
}

func (a *SmfApp) Processor() *processor.Processor {
	return a.processor
}

func (a *SmfApp) SetLogEnable(enable bool) {
	logger.MainLog.Infof("Log enable is set to [%v]", enable)
	if enable && logger.Log.Out == os.Stderr {
		return
	} else if !enable && logger.Log.Out == io.Discard {
		return
	}

	a.cfg.SetLogEnable(enable)
	if enable {
		logger.Log.SetOutput(os.Stderr)
	} else {
		logger.Log.SetOutput(io.Discard)
	}
}

func (a *SmfApp) SetLogLevel(level string) {
	lvl, err := logrus.ParseLevel(level)
	if err != nil {
		logger.MainLog.Warnf("Log level [%s] is invalid", level)
		return
	}

	logger.MainLog.Infof("Log level is set to [%s]", level)
	if lvl == logger.Log.GetLevel() {
		return
	}

	a.cfg.SetLogLevel(level)
	logger.Log.SetLevel(lvl)
}

func (a *SmfApp) SetReportCaller(reportCaller bool) {
	logger.MainLog.Infof("Report Caller is set to [%v]", reportCaller)
	if reportCaller == logger.Log.ReportCaller {
		return
	}

	a.cfg.SetLogReportCaller(reportCaller)
	logger.Log.SetReportCaller(reportCaller)
}

func (a *SmfApp) Start() {
	if a.closeSMContextStore != nil {
		defer func() {
			if err := a.closeSMContextStore(); err != nil {
				logger.MainLog.Errorf("Close SM context store: %v", err)
			}
		}()
	}
	if a.setLease != nil {
		if agent := a.cfg.Configuration.PFCP.N4VIPAgent; agent != nil {
			if !a.connectN4VIPAgent(agent.Socket) {
				return
			}
			defer func() { _ = a.n4Agent.close() }()
		}
		if err := a.setLease.run(a.ctx, func(leaderCtx context.Context) {
			stop := context.AfterFunc(leaderCtx, a.cancel)
			defer stop()
			pfcp := a.cfg.Configuration.PFCP
			if pfcp.SharedN4VIPInterface != "" {
				if a.n4Agent != nil && !a.assignN4VIP() {
					return
				}
				if !waitForN4VIP(a.ctx, pfcp.SharedN4VIPInterface, pfcp.ListenAddr) {
					return
				}
				go a.monitorN4VIP(pfcp.SharedN4VIPInterface, pfcp.ListenAddr)
				// Previous owners may be superseded once the previous active can
				// no longer change the sessions. With the external controller,
				// the proof is that it assigns the VIP only after confirming that
				// the previous holder stopped or was fenced. With the pod-local
				// agent, the proof is the UPF: configuration requires
				// takeoverEnterpriseId, so the UPF rejects session writes that
				// carry an older ownership generation.
				// Without a shared VIP, takeover keeps waiting for heartbeat expiry.
				if err := a.processor.SupersedeSMContextOwners(leaderCtx); err != nil {
					logger.MainLog.Warnf("Supersede previous SM context owners: %v", err)
				}
			}
			a.startActive()
		}); err != nil {
			logger.MainLog.Errorf("SMF Set leader election: %v", err)
		}
		return
	}
	a.startActive()
}

func (a *SmfApp) startActive() {
	logger.InitLog.Infoln("Server started")

	a.wg.Add(1)
	go a.listenShutDownEvent()

	// PFCP must be ready and injected into Processor before SBI accepts any
	// PDU Session request. Otherwise an early SBI request can observe a nil
	// PFCP client while the application is only partially started.
	if err := a.pfcpStart(a); err != nil {
		logger.MainLog.Errorf("PFCP server startup failed: %+v", err)
		a.cancel()
		a.WaitRoutineStopped()
		return
	}

	if a.setLease != nil && !a.waitForSetAssociation() {
		a.WaitRoutineStopped()
		return
	}

	if pfcp := a.cfg.Configuration.PFCP; a.setLease != nil && pfcp.EagerTakeoverEnabled() {
		// Restoring sessions must not delay SBI startup or readiness; the
		// lazy path stays the fallback for whatever this pass cannot restore.
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.processor.RunEagerTakeover(a.ctx, pfcp.EagerTakeoverConcurrency())
		}()
	}

	a.wg.Add(1)
	go func() { defer a.wg.Done(); a.processor.RunChargingRetries(a.ctx) }()

	if err := a.sbiServer.Run(context.Background(), &a.wg); err != nil {
		logger.MainLog.Errorf("SBI server startup failed: %+v", err)
		a.cancel()
		a.WaitRoutineStopped()
		return
	}

	if a.endpointSlice != nil {
		a.wg.Add(1)
		go func() { defer a.wg.Done(); a.endpointSlice.publish(a.ctx, a.SMFSetReady) }()
	}

	if a.cfg.AreMetricsEnabled() && a.metricsServer != nil {
		go func() {
			a.metricsServer.Run(&a.wg)
		}()
	}

	a.WaitRoutineStopped()
}

func (a *SmfApp) listenShutDownEvent() {
	defer func() {
		if p := recover(); p != nil {
			// Print stack for panic to log. Fatalf() will let program exit.
			logger.MainLog.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
		}
		a.wg.Done()
	}()

	<-a.ctx.Done()
	a.terminateProcedure()
}

func (a *SmfApp) Terminate() {
	a.cancel()
}

func (a *SmfApp) terminateProcedure() {
	logger.MainLog.Infof("Terminating SMF...")
	a.pfcpTerminate()

	// no heartbeat PATCH or re-registration PUT may land after the deregistration
	a.Consumer().WaitHeartbeatStopped()
	a.deregisterNFInstance()

	a.sbiServer.Stop()
	logger.MainLog.Infof("SMF SBI Server terminated")
	if a.metricsServer != nil {
		a.metricsServer.Stop()
		logger.MainLog.Infof("SMF Metrics Server terminated")
	}
}

func (a *SmfApp) deregisterNFInstance() {
	// The next leader registers under the same ID. Let the NRF expire an abandoned profile.
	if a.cfg.Configuration.SharedNfInstanceId != "" {
		return
	}
	err := a.Consumer().SendDeregisterNFInstance()
	if err != nil {
		switch apiErr := err.(type) {
		case openapi.GenericOpenAPIError:
			switch errModel := apiErr.Model().(type) {
			case NFMgmt.DeregisterNFInstanceError:
				pd := &errModel.ProblemDetails
				logger.MainLog.Errorf("Deregister NF instance Failed Problem[%+v]", pd)
			case error:
				logger.MainLog.Errorf("Deregister NF instance Error[%+v]", err)
			}
		case error:
			logger.MainLog.Errorf("Deregister NF instance Error[%+v]", err)
		}
	} else {
		logger.MainLog.Infof("Deregister from NRF successfully")
	}

}

func (a *SmfApp) WaitRoutineStopped() {
	a.wg.Wait()
	logger.MainLog.Infof("SMF App is terminated")
}
