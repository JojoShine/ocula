export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { startSourceSync } = await import("./lib/rule-sources");
    startSourceSync();
    const {startIntel}=await import("./lib/intel-jobs");
    startIntel();
    const { startAttackExpiry } = await import("./lib/attack-retention");
    startAttackExpiry();
    const { startVersionReview } = await import("./lib/review-precompute");
    const { versionGroups } = await import("./lib/review-queue");
    const { prisma } = await import("./lib/prisma");
    startVersionReview(() => versionGroups(prisma));
    const { startHostMonitor } = await import("./lib/host-scheduler");
    startHostMonitor();
    const { startServiceMonitor } = await import("./lib/service-scheduler");
    startServiceMonitor();
    const { startIncidentMonitor } = await import("./lib/incident-scheduler");
    startIncidentMonitor();
    const { startCveCatalogSync } = await import("./lib/cve-sync");
    startCveCatalogSync();
    if (process.env.OCULA_DEVICE_KEY_FILE) {
      const { startDeviceMonitor } = await import("./lib/device-scheduler");
      startDeviceMonitor();
    }
  }
}
