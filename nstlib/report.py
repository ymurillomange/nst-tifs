"""Helper to print analysis output and persist logs and structured metrics to results/."""
import json

from . import config


class Report:
    """Accumulator for stdout logs (.txt) and key scalar/structured metrics (.json).

    Attributes:
        name: Base filename stem under results/.
        lines: Accumulated log lines written to <name>.txt.
        values: Dictionary of named metrics written to <name>.json.
    """

    def __init__(self, name):
        """Initialize a report writer for a given output stem.

        Args:
            name: Output file stem (for example 'sec05_campaigns').
        """
        self.name = name
        self.lines = []
        self.values = {}

    def __call__(self, text=""):
        """Print one line immediately and append it to the report buffer.

        Args:
            text: Message or line to log.
        """
        # flush immediately so long-running scripts show progress in real time
        print(text, flush=True)
        self.lines.append(str(text))

    def value(self, key, val):
        """Store a metric under key for JSON export and return it unchanged.

        Args:
            key: Metric name in the output JSON object.
            val: Metric value (converted with default=float when serialized).

        Returns:
            The input val unmodified.
        """
        self.values[key] = val
        return val

    def save(self):
        """Write collected log lines to results/<name>.txt and values (if any) to <name>.json."""
        with open(config.results_path(self.name + ".txt"), "w") as f:
            f.write("\n".join(self.lines) + "\n")
        # Convert numpy/pandas scalars via default=float so json.dump never chokes on int64/float64.
        if self.values:
            with open(config.results_path(self.name + ".json"), "w") as f:
                json.dump(self.values, f, indent=1, default=float)
        print(f"    results: {config.results_path(self.name + '.txt')}")
