// First boot only. The entrypoint redirects stdout to a private file in the volume.
const [, , server, logStateDir] = process.argv;

async function register() {
  const headers = { "content-type": "application/json" };
  const login = await fetch(server + "/api/v1/auth/login", {
    method: "POST", headers,
    body: JSON.stringify({ username: process.env.OCULA_ADMIN_USERNAME, password: process.env.OCULA_ADMIN_PASSWORD }),
  });
  if (!login.ok) throw new Error("login failed");
  headers.cookie = login.headers.get("set-cookie").split(";")[0];
  const response = await fetch(server + "/api/v1/agents", {
    method: "POST", headers,
    body: JSON.stringify({ name: "容器日志发现", mode: "logs" }),
  });
  if (response.status !== 201) throw new Error("registration failed");
  const { agent, token } = await response.json();
  if (!agent.id || agent.mode !== "logs" || !token) throw new Error("invalid registration");
  process.stdout.write(JSON.stringify({
    nodeId: agent.id, mode: "logs", server, token, logStateDir, includeEphemeralRaw: false,
  }));
}
register().catch(() => {
  console.error("Failed to register the built-in log Agent");
  process.exitCode = 1;
});
