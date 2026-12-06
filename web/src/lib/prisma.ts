import { PrismaClient } from "@prisma/client";

const globalForPrisma = globalThis as unknown as {
  __oculaPrisma?: PrismaClient;
};

export const prisma: PrismaClient =
  globalForPrisma.__oculaPrisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"],
  });

if (process.env.NODE_ENV !== "production") {
  globalForPrisma.__oculaPrisma = prisma;
}

export default prisma;
