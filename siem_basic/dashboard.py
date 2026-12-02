import requests
from rich.text import Text
from textual.app import App
from textual.containers import Horizontal
from textual.widgets import Header, Footer, Input, Select, Button, Static, DataTable

"""
Retrives logs from the API and shows it in a table/dashboard

"""

API_URL = "http://127.0.0.1:8000/logs"


class LogDashboard(App):
    TITLE = "SENTINEL - Basic Log Explorer"
    CSS = """
    Screen { padding: 0 1; }
    Horizontal { height: 3; }
    Input, Select { width: 1fr; }
    Button { margin-left: 1; }
    #status { height: 2; padding: 0 1; }
    DataTable { height: 1fr; border: round $primary; }
    """

    def compose(self):
        yield Header()
        with Horizontal():
            yield Select([("All sources", ""), ("Apache Access", "apache_access"),
                          ("Apache Error", "apache_error"), ("Debian Auth", "debian_auth")],
                         value="", allow_blank=False, id="source")
            yield Input(placeholder="Result (e.g. failure)", id="result")
        with Horizontal():
            yield Input(placeholder="Username", id="username")
            yield Input(placeholder="Source IP", id="source-ip")
        with Horizontal():
            yield Input(placeholder="Search raw logs", id="search")
            yield Button("Filter", id="filter", variant="primary")
            yield Button("Clear", id="clear")
        yield Static("Connecting to API...", id="status", markup=False)
        yield DataTable(zebra_stripes=True, cursor_type="row")
        yield Footer()

    def on_mount(self):
        table = self.query_one(DataTable)
        table.add_columns("Time", "Source", "IP", "Username", "Event", "Result", "Message")
        self.load_logs()

    def load_logs(self):
        params = {
            "source": self.query_one("#source", Select).value,
            "result": self.query_one("#result", Input).value,
            "username": self.query_one("#username", Input).value,
            "source_ip": self.query_one("#source-ip", Input).value,
            "search": self.query_one("#search", Input).value
        }
        table = self.query_one(DataTable)
        status = self.query_one("#status", Static)
        table.clear()
        try:
            response = requests.get(API_URL, params=params, timeout=3)
            response.raise_for_status()
            logs = response.json()
        except (requests.RequestException, ValueError):
            status.update("API unavailable - run parser.py and start the API.")
            return

        for log in logs:
            table.add_row(Text(log["timestamp"]), Text(log["source"]),
                          Text(log["source_ip"] or "-"), Text(log["username"] or "-"),
                          Text(log["event"]), Text(log["result"]), Text(log["message"]))
        status.update(f"API connected | Matching logs: {len(logs)}")

    def on_button_pressed(self, event):
        if event.button.id == "clear":
            self.query_one("#source", Select).value = ""
            for field in ("result", "username", "source-ip", "search"):
                self.query_one(f"#{field}", Input).value = ""
        self.load_logs()

    def on_input_submitted(self, event):
        self.load_logs()


if __name__ == "__main__":
    LogDashboard().run()
