const $ = (id) => document.getElementById(id);
let csrfToken = "";

// The browser adds the cookie by itself. No script can read it.
async function call(method, path, body) {
	const headers = { "x-csrf-token": csrfToken };
	if (body) headers["content-type"] = "application/json";
	return fetch(path, { method, headers, body: body && JSON.stringify(body) });
}

async function explain(response) {
	if (response.status === 429) {
		return `Too many attempts. Try again in ${response.headers.get("retry-after")} seconds.`;
	}
	return `${response.status}: ${await response.text()}`;
}

async function show(message = "") {
	const response = await call("GET", "/me");
	$("login").hidden = response.ok;
	$("account").hidden = !response.ok;
	$("message").textContent = message;
	if (!response.ok) return;
	const me = await response.json();
	csrfToken = me.csrf_token;
	$("name").textContent = me.user_name;
	$("email").textContent = me.email ?? "no email address";
	const sessions = await (await call("GET", "/sessions")).json();
	$("sessions").replaceChildren(...sessions.map(sessionItem));
}

function sessionItem(session) {
	const item = document.createElement("li");
	item.append(new Date(session.started_at * 1000).toLocaleString() + " ");
	if (session.current) {
		item.append("(this one)");
	} else {
		const button = document.createElement("button");
		button.textContent = "End";
		button.onclick = () => act("DELETE", `/sessions/${session.id}`, null, "Session ended.");
		item.append(button);
	}
	return item;
}

async function act(method, path, body, done) {
	const response = await call(method, path, body);
	await show(response.ok ? done : await explain(response));
	return response.ok;
}

$("login").onsubmit = async (event) => {
	event.preventDefault();
	const input = Object.fromEntries(new FormData(event.target));
	input.stay_signed_in = "stay_signed_in" in input;
	if (await act("POST", "/login", input, "Signed in.")) event.target.reset();
};
$("password").onsubmit = async (event) => {
	event.preventDefault();
	const input = Object.fromEntries(new FormData(event.target));
	if (await act("POST", "/password/change", input, "Password changed.")) event.target.reset();
};
$("logout").onclick = () => act("POST", "/logout", null, "Signed out.");

show();
