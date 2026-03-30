from flask import Flask, render_template_string
import random

app = Flask(__name__)

HTML = """
<!doctype html>
<html>
<head>
    <title>AI NIDS Dashboard</title>
    <style>
        body {
            font-family: Arial;
            background: #0b1220;
            color: white;
            padding: 20px;
        }
        .card {
            background: #16213e;
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 15px;
        }
        .title {
            font-size: 28px;
            font-weight: bold;
        }
        .alert {
            color: #ff4d4d;
            font-weight: bold;
        }
        .normal {
            color: #4dff88;
            font-weight: bold;
        }
    </style>
</head>
<body>
    <div class="title">🚨 AI-Based Network Intrusion Detection Dashboard</div>
    <br>

    <div class="card">
        <h2>Total Packets Monitored</h2>
        <p>{{ total_packets }}</p>
    </div>

    <div class="card">
        <h2>Intrusions Detected</h2>
        <p class="alert">{{ intrusions }}</p>
    </div>

    <div class="card">
        <h2>Status</h2>
        <p class="{{ status_class }}">{{ status }}</p>
    </div>
</body>
</html>
"""

@app.route("/")
def home():
    total_packets = random.randint(100, 1000)
    intrusions = random.randint(1, 50)
    status = "System Active"
    status_class = "normal"

    return render_template_string(
        HTML,
        total_packets=total_packets,
        intrusions=intrusions,
        status=status,
        status_class=status_class
    )

if __name__ == "__main__":
    app.run(debug=True)