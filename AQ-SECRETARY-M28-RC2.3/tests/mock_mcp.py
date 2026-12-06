"""Deterministic stand-in for a Playwright MCP stdio client (synthetic tests only).

It speaks the same tool names and returns text in the same shape as
@playwright/mcp 0.0.86 ("- Page URL:", "- Page Title:", inline yaml snapshot,
"Downloaded file X to "./X"", "[File chooser]"). A shared SyntheticSite holds the
"server-side" state so tests can model submissions, challenges and redirects.
"""

from __future__ import annotations

from pathlib import Path

from aqsec.mcp_stdio import MCPError


class SyntheticSite:
    def __init__(self):
        # url -> {"title", "body", "links": {target: url}, "downloads": {target: (name, bytes)},
        #         "redirect": url, "submit": {target: url}}
        self.pages: dict[str, dict] = {}
        self.submissions: list[dict] = []
        self.challenge_after_submit: str | None = None  # body text shown after the next submit
        self.cleared: set[str] = set()

    def page(self, url, title, body, **kw):
        self.pages[url] = {"title": title, "body": body} | kw
        return self


class MockMCP:
    instances: list["MockMCP"] = []

    def __init__(self, site: SyntheticSite, profile: str, work: Path, headless: bool):
        self.site, self.profile, self.work, self.headless = site, profile, Path(work), headless
        self.url = "about:blank"
        self.override: str | None = None  # page body overriding the current page (challenge)
        self._alive = False
        self.calls: list[tuple[str, dict]] = []
        self.fail_next: str | None = None
        MockMCP.instances.append(self)

    # transport API used by BrowserController
    def start(self):
        self._alive = True
        return {"serverInfo": {"name": "mock-playwright-mcp"}}

    def alive(self):
        return self._alive

    def close(self, grace=3.0):
        self._alive = False

    def kill(self, p=None):
        self._alive = False

    def crash(self):
        self._alive = False

    def _render(self, extra: str = "") -> dict:
        p = self.site.pages.get(self.url, {"title": "", "body": ""})
        body = self.override if self.override is not None else p["body"]
        if self.override is None and self.url in self.site.cleared and "after" in p:
            body = p["after"]  # page content once the (test) verification passed
        text = (f"### Page\n- Page URL: {self.url}\n- Page Title: {p['title']}\n### Snapshot\n```yaml\n"
                f"- generic [ref=e1]: {body}\n```\n{extra}")
        return {"text": text, "is_error": False, "images": []}

    def call_tool(self, name: str, args: dict, timeout=None) -> dict:
        self.calls.append((name, dict(args)))
        if not self._alive:
            raise MCPError("process exited")
        if self.fail_next == name:
            self.fail_next = None
            self._alive = False
            raise MCPError("browser closed unexpectedly")
        if name == "browser_navigate":
            url = args["url"]
            page = self.site.pages.get(url)
            self.override = None
            self.url = page.get("redirect", url) if page else url
            return self._render()
        if name in ("browser_snapshot",):
            if self.override and self.url in self.site.cleared:
                self.override = None
            return self._render()
        if name == "browser_click":
            page = self.site.pages.get(self.url, {})
            t = args.get("target")
            if t in page.get("downloads", {}):
                fname, data = page["downloads"][t]
                (self.work / fname).write_bytes(data)
                return self._render(f'- Downloaded file {fname} to "./{fname}"\n')
            if t in page.get("submit", {}):
                self.site.submissions.append({"url": self.url, "target": t, "profile": self.profile})
                self.url = page["submit"][t]
                if self.site.challenge_after_submit:
                    self.override = self.site.challenge_after_submit
                    self.site.challenge_after_submit = None
                return self._render()
            if t in page.get("links", {}):
                self.url = page["links"][t]
                self.override = None
                return self._render()
            if t in page.get("test_widget", {}):
                self.site.cleared.add(self.url)
                return self._render()
            if t in page.get("file_chooser", {}):
                return self._render("### Modal state\n- [File chooser]: can be handled by browser_file_upload\n")
            return {"text": f"### Error\nElement {t} not found", "is_error": True}
        if name == "browser_file_upload":
            for pth in args.get("paths", []):
                self.site.submissions.append({"upload": Path(pth).name, "bytes": Path(pth).read_bytes()})
            return self._render()
        if name == "browser_take_screenshot":
            return {"text": "Took the viewport screenshot", "is_error": False,
                    "images": [{"mimeType": "image/png", "data": "iVBORw0KGgo="}]}
        if name in ("browser_type", "browser_press_key", "browser_wait_for", "browser_tabs", "browser_select_option",
                    "browser_fill_form", "browser_handle_dialog", "browser_navigate_back"):
            return self._render()
        raise MCPError(f"tool {name} not provided by mock")


def factory(site: SyntheticSite):
    def make(profile, work, headless):
        return MockMCP(site, profile, work, headless)
    return make
