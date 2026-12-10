"""Uses the lab in Chrome and takes the pictures in docs/.

    npm run build
    python tools/see_it_run.py                                       the built playground, and the real servers
    python tools/see_it_run.py https://lukascs.github.io/login-lab/  the published playground only

Needs Python with Playwright and an installed Chrome. Exit code 1 when a check fails. The servers it starts
are stopped at the end, whatever happens.
"""
import functools
import http.server
import pathlib
import socket
import subprocess
import sys
import threading
import time

from playwright.sync_api import expect, sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("ok   " if good else "FAIL ") + name, detail)


def port_open(port):
    with socket.socket() as probe:
        probe.settimeout(0.3)
        return probe.connect_ex(("127.0.0.1", port)) == 0


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def playground(browser, url, pictures):
    page = browser.new_page(viewport={"width": 1180, "height": 900})
    problems = []
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
    page.goto(url)
    page.wait_for_selector("html[data-ready=yes]")

    page.click("#run-flow")
    expect(page.locator("#flow-out .verdict")).to_contain_text("Signed in. Ana is signed in to Lab Notes as Ana Rojas.")
    steps = page.locator("#flow-out .step")
    check("the sign-in is shown message by message", steps.count() == 24 and "GET https://id.lab.test/authorize" in page.inner_text("#flow-out"), f"{steps.count()} lines")
    token = page.inner_text("#flow-out .token")
    check("the ID token is opened and explained", '"user-ana"' in token and '"lab-notes"' in token and '"alg":"RS256"' in token and "342 characters" in token)
    check("no password is on the page", "ana-pass" not in page.inner_text("#flow-out"))
    if pictures:
        page.locator("#flow").screenshot(path=DOCS / "sign-in.png")

    check("nine switches, all on", page.locator(".switch input").count() == 9 and page.inner_text("#count") == "9 of 9 on")
    page.click("#run-all")
    expect(page.locator("#score")).to_have_text("0 of 7 attacks worked")
    check("with everything on, all seven attacks are stopped", page.locator(".verdict.stopped").count() == 7)
    stopped = page.inner_text("#redirect-trick .verdict")
    check("a stopped attack says what stopped it", "is not a registered address of Lab Notes" in stopped, stopped[:90])

    page.click("#all-off")
    page.click("#run-all")
    expect(page.locator("#score")).to_have_text("7 of 7 attacks worked")
    check("with everything off, all seven work", page.locator("#attacks .verdict.worked").count() == 7)
    worked = page.inner_text("#login-csrf .verdict")
    check("and each says what the attacker got", "Ana’s browser is signed in to Lab Notes as Mallory." in worked)

    page.check("#d-checkState")
    page.click("#login-csrf button")
    page.click("#code-interception button")
    expect(page.locator("#login-csrf .verdict")).to_contain_text("Stopped.")
    check("one switch stops its attack and leaves the others open", "worked" in page.locator("#code-interception .verdict").get_attribute("class"))
    page.locator("#login-csrf summary").click()
    check("a run can be read message by message, the attacker in it", page.locator("#login-csrf .step.note.by-mallory").count() == 1)
    if pictures:
        page.locator("#login-csrf").screenshot(path=DOCS / "attack.png")

    page.click("#run-table")
    expect(page.locator(".matrix tbody tr")).to_have_count(7, timeout=30000)
    cells = page.locator(".matrix td.stops").count()
    made = page.locator(".matrix td.stops.made").count()
    check("the table is worked out: 10 cells stop something, 7 of them the defence made for it", cells == 10 and made == 7, f"{cells} and {made}")
    check("it names the control runs and the switch that locks everybody out", "all seven attacks work" in page.inner_text("#table-out") and "“Require PKCE” stops nothing alone" in page.inner_text("#table-out"))
    if pictures:
        page.locator("#table").screenshot(path=DOCS / "table.png")

    page.set_viewport_size({"width": 390, "height": 800})
    check("the page fits a phone", page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
    check("no script errors", not problems, str(problems[:2]))
    page.close()


def real_servers(browser):
    if port_open(4055) or port_open(4056):
        check("ports 4055 and 4056 are free", False, "stop what listens there first")
        return
    server = subprocess.Popen(["node", "src/server.ts"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(80):
            if port_open(4055) and port_open(4056):
                break
            if server.poll() is not None:
                check("the servers start", False, server.stderr.read().decode(errors="replace")[-400:])
                return
            time.sleep(0.25)
        page = browser.new_page(viewport={"width": 900, "height": 700})
        page.goto("http://127.0.0.1:4056/")
        page.click("text=Sign in with the lab's provider")
        expect(page.locator("h1")).to_have_text("Sign in")
        check("the browser really travels to the provider", page.url.startswith("http://127.0.0.1:4055/authorize?") and "code_challenge=" in page.url)
        page.fill("[name=username]", "ana")
        page.fill("[name=password]", "wrong")
        page.click("button")
        expect(page.locator("[role=alert]")).to_have_text("Name or password is wrong.")
        page.fill("[name=username]", "ana")
        page.fill("[name=password]", "ana-pass")
        page.click("button")
        expect(page.locator("h1")).to_have_text("Lab Notes wants to know who you are")
        page.screenshot(path=DOCS / "consent.png")
        page.click("text=Allow")
        expect(page.locator("#who")).to_have_text("Ana Rojas")
        check("and comes back signed in, with no code left in the address", page.url == "http://127.0.0.1:4056/")
        check("a script on the page cannot read the session", page.evaluate("document.cookie") == "")
        page.click("text=Get new tokens")
        expect(page.locator("#who")).to_have_text("Ana Rojas")
        page.go_back()
        page.goto("http://127.0.0.1:4056/login")  # signed in at the provider already: straight to the question
        expect(page.locator("h1")).to_have_text("Lab Notes wants to know who you are")
        page.click("text=Deny")
        expect(page.locator("h1")).to_have_text("Sign-in refused")
        check("saying no is told to the app as an error, not as silence", "access_denied" in page.inner_text("main"))
        page.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
        time.sleep(0.3)
        check("the servers this run started are stopped", not port_open(4055) and not port_open(4056))


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        if len(sys.argv) > 1:
            playground(browser, sys.argv[1], pictures=False)
        else:
            DOCS.mkdir(exist_ok=True)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(ROOT / "site")))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                playground(browser, f"http://127.0.0.1:{server.server_port}/", pictures=True)
            finally:
                server.shutdown()
            real_servers(browser)
        browser.close()
    print(sum(results), "of", len(results))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
