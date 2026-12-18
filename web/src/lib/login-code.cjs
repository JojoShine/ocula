const { createHmac } = require("node:crypto");

/** @param {string} nonce @param {string} secret */
function loginCode(nonce, secret) {
  const bytes = createHmac("sha256", secret).update("ocula:login-image:v1:" + nonce).digest();
  return String(bytes.readUIntBE(0, 6) % 100000).padStart(5, "0");
}

// Container provisioning uses the deployment secret to answer the same one-use challenge.
/** @param {string} root @param {NodeJS.ProcessEnv} [env] */
async function localLogin(root, env = process.env) {
  const url = new URL(root + "auth/login");
  if (url.origin !== "http://127.0.0.1:3200" || !env.OCULA_SESSION_SECRET) {
    throw new Error("Local login requires the Web container");
  }
  const challenge = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(12000) });
  const cookie = challenge.headers.get("set-cookie")?.split(";")[0];
  await challenge.arrayBuffer();
  if (!challenge.ok || !cookie || !/^ocula_login=[a-f0-9]{48}$/.test(cookie)) {
    throw new Error("Login challenge unavailable");
  }
  return fetch(url, {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(12000),
    headers: { cookie, "content-type": "application/json" },
    body: JSON.stringify({
      username: env.OCULA_ADMIN_USERNAME, password: env.OCULA_ADMIN_PASSWORD,
      captcha: loginCode(cookie.split("=")[1], env.OCULA_SESSION_SECRET),
    }),
  });
}

module.exports = { loginCode, localLogin };
