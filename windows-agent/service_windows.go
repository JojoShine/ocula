package main

import "golang.org/x/sys/windows/svc/mgr"

const verifyArgument = "verify-heartbeat"
const serviceName = "OculaWindows"
const serviceAccount = `NT SERVICE\` + serviceName

func registerService(exe string) (*mgr.Service, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer manager.Disconnect()
	return manager.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      "Ocula Windows Collector",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: serviceAccount,
	})
}
