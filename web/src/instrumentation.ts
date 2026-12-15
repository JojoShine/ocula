export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { startHostMonitor } = await import("./lib/host-scheduler");
  startHostMonitor();
  const { startServiceMonitor } = await import("./lib/service-scheduler");
  startServiceMonitor();
  if (process.env.OCULA_DEVICE_KEY_FILE) {
    const { startDeviceMonitor } = await import("./lib/device-scheduler");
    startDeviceMonitor();
  }
}
