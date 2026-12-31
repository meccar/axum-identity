const $ = (id) => document.getElementById(id);
let csrfToken = "";
let staySignedIn = false;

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
	$("code").hidden = true;
	$("account").hidden = !response.ok;
	$("message").textContent = message;
	if (!response.ok) return;
	const me = await response.json();
	csrfToken = me.csrf_token;
	$("name").textContent = me.user_name;
	$("email").textContent = me.email ?? "no email address";
	$("two-factor-status").textContent = me.two_factor
		? `On. ${me.recovery_codes_left} recovery codes left.`
		: "Off.";
	for (const id of ["session-code", "current-code", "password-code"]) $(id).hidden = !me.two_factor;
	for (const button of $("two-factor").querySelectorAll("button")) {
		button.hidden = !me.two_factor && button.value !== "enroll";
	}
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
		button.type = "button"; // Otherwise the Enter key would end the first one.
		button.onclick = () => endSession(session.id);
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
	const response = await call("POST", "/login", input);
	if (response.status === 202) {
		staySignedIn = input.stay_signed_in;
		event.target.reset();
		$("login").hidden = true;
		$("code").hidden = false;
		$("message").textContent = "";
		return;
	}
	await show(response.ok ? "Signed in." : await explain(response));
	if (response.ok) event.target.reset();
};
$("code").onsubmit = async (event) => {
	event.preventDefault();
	const input = Object.fromEntries(new FormData(event.target));
	input.stay_signed_in = staySignedIn;
	const response = await call("POST", "/login/code", input);
	event.target.reset();
	if (response.ok) return show("Signed in.");
	// The server does not say whether another code can help: after five, start again.
	$("message").textContent = `${await explain(response)}. Try the next code, or reload the page.`;
};
$("end-session").onsubmit = (event) => event.preventDefault();
async function endSession(id) {
	const form = $("end-session");
	if (!form.reportValidity()) return;
	const { password, code } = Object.fromEntries(new FormData(form));
	form.reset();
	await act("POST", `/sessions/${id}/end`, { password, code: code || null }, "Session ended.");
}
$("two-factor").onsubmit = async (event) => {
	event.preventDefault();
	const action = event.submitter.value;
	const { password, code } = Object.fromEntries(new FormData(event.target));
	event.target.reset();
	$("confirm").hidden = $("recovery").hidden = true;
	let response = await call("POST", "/password/confirm", { password });
	if (!response.ok) return show(await explain(response));
	await show();
	// enroll takes the password itself now; disable and recovery-codes ignore it and use the code.
	response = await call("POST", `/two-factor/${action}`, { password, code: code || null });
	if (!response.ok) return show(await explain(response));
	if (action === "disable") return show("Two-factor sign-in is off.");
	const result = await response.json();
	if (action === "recovery-codes") return showRecoveryCodes(result);
	$("secret").textContent = result.secret;
	$("link").href = result.link;
	$("confirm").hidden = false;
};
$("confirm").onsubmit = async (event) => {
	event.preventDefault();
	const input = Object.fromEntries(new FormData(event.target));
	event.target.reset();
	const response = await call("POST", "/two-factor/confirm", input);
	if (!response.ok) return show(await explain(response));
	$("confirm").hidden = true;
	await showRecoveryCodes(await response.json());
};
async function showRecoveryCodes(codes) {
	await show("Two-factor sign-in is on.");
	$("recovery-codes").replaceChildren(
		...codes.map((code) => {
			const item = document.createElement("li");
			item.textContent = code;
			return item;
		}),
	);
	$("recovery").hidden = false;
}
$("password").onsubmit = async (event) => {
	event.preventDefault();
	const form = event.target;
	const { code, ...input } = Object.fromEntries(new FormData(form));
	if (code) {
		// The proof with both factors lasts a few minutes, and the code works only once.
		const proof = { password: input.current, code };
		const response = await call("POST", "/password/confirm", proof);
		form.elements.code.value = "";
		if (response.status === 401) {
			// After wrong codes, perhaps of someone who knows the password, the app's codes are refused.
			return show("Wrong password or code. If the app's codes keep failing, use a recovery code.");
		}
		if (!response.ok) return show(await explain(response));
		await show(); // For the new CSRF token
	}
	if (await act("POST", "/password/change", input, "Password changed.")) form.reset();
};
$("logout").onclick = () => {
	$("confirm").hidden = $("recovery").hidden = true;
	return act("POST", "/logout", null, "Signed out.");
};

show();
