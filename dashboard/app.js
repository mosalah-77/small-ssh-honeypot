// Everything an attacker typed goes into the page with textContent or as a
// plain string to append(), never as HTML, so it shows up as text and can't run.
const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const code = (value) => el("code", "", value === "" ? "(empty)" : String(value));

function rankList(id, values) {
  const tally = new Map();
  for (const v of values) tally.set(v, (tally.get(v) || 0) + 1);
  const rows = [...tally].sort((a, b) => b[1] - a[1]).slice(0, 8);
  if (!rows.length) return $(id).replaceChildren(el("li", "none", "Nothing yet"));
  const max = rows[0][1];
  $(id).replaceChildren(...rows.map(([value, count]) => {
    const fill = el("span", "fill");
    fill.style.width = `${(count / max) * 100}%`;
    const track = el("span", "track");
    track.setAttribute("aria-hidden", "true");
    track.append(fill);
    const label = el("span");
    label.append(code(value));
    const li = el("li");
    li.append(label, el("span", "count", count), track);
    return li;
  }));
}

// What each kind of event looks like in the feed: a tag and a sentence.
function describe(e) {
  switch (e.event) {
    case "login":
      return e.success
        ? ["Let in", [e.ip, " logged in as ", code(e.user), " with ", code(e.password)]]
        : ["Refused", [e.ip, " tried ", code(e.user), " with ", code(e.password)]];
    case "too_many_tries":
      return ["Cut off", [e.ip, " was disconnected after 6 wrong passwords"]];
    case "command":
      return ["Command", [code(e.user), " typed ", code(e.command)]];
    case "logout":
      return ["Left", [code(e.user), " logged out"]];
  }
  return null; // connect and client events are counted, not listed
}

const TAG_STYLE = { "Let in": "in", Refused: "no", "Cut off": "cut", Command: "cmd", Left: "left" };

function feedItem(e) {
  const [tag, words] = describe(e);
  const li = el("li");
  const when = new Date(e.time);
  const time = el("time", "", when.toLocaleTimeString());
  time.dateTime = e.time;
  const what = el("span", "what");
  what.append(...words);
  li.append(time, el("span", `tag ${TAG_STYLE[tag]}`, tag), what);
  return li;
}

function render(events) {
  const logins = events.filter((e) => e.event === "login");
  const commands = events.filter((e) => e.event === "command");
  $("empty").hidden = events.length > 0;
  $("attempts").textContent = logins.length;
  $("let-in").textContent = logins.filter((e) => e.success).length;
  $("commands").textContent = commands.length;
  $("addresses").textContent = new Set(logins.map((e) => e.ip)).size;
  rankList("users", logins.map((e) => e.user));
  rankList("passwords", logins.map((e) => e.password));
  rankList("tools", events.filter((e) => e.event === "client").map((e) => e.version));
  rankList("command-list", commands.map((e) => e.command));
  const recent = events.filter(describe).slice(-100).reverse();
  $("feed").replaceChildren(...(recent.length ? recent.map(feedItem) : [el("li", "none", "Nothing yet")]));
}

async function refresh() {
  try {
    const response = await fetch("/events", { cache: "no-store" });
    render(await response.json());
    $("status").textContent = `Live, updated ${new Date().toLocaleTimeString()}`;
    $("status").classList.remove("offline");
  } catch {
    $("status").textContent = "Can't reach dashboard.py. Is it still running?";
    $("status").classList.add("offline");
  }
}

refresh();
setInterval(refresh, 2000);
