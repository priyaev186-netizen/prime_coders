# AI-Driven Threat Detection & Simulation Engine
*Hack Malenadu '26 Project*

Welcome to the Threat Engine! This system uses a decoupled FastAPI backend with WebSocket streaming to monitor a live stream of simulated events (500+ ev/s) and detect anomalies using heuristic logic.

## Prerequisites
You need **Python 3.8+** installed on your laptop. 
Everything is built natively in Python using standard libraries except for a few lightweight API dependencies.

## How to Run It

### Step 1: Install Dependencies
Open your Terminal (Mac/Linux) or Command Prompt (Windows), navigate to this project folder, and run:
```bash
pip install -r requirements.txt
```
*(If `pip` doesn't work, try `pip3 install -r requirements.txt` or `python -m pip install -r requirements.txt` depending on your OS).*

### Step 2: Start the Backend server
In the terminal, run the backend server:
```bash
python app.py
```
*(Leave this terminal window open. If `python` command fails, try `python3 app.py`)*

### Step 3: Open the Dashboard
Open your web browser (Chrome/Edge/Arc) and go to:
➡️ **http://localhost:8000**

You will see the shiny new SOC (Security Operations Center) dashboard! You'll notice it's "Live", but the ingestion rate is at zero because we need to start the simulation.

### Step 4: Start the Threat Simulator
Open a **second, completely entirely new terminal window**, navigate to this project folder again, and run the simulator:
```bash
python simulation.py
```

### The Live Demo
Now look at your browser! You will see the event ingestion strictly jump up to over 500+ events/sec. Keep watching the dashboard for about a minute. The simulator is secretly injecting Brute Force, Lateral Movement, and Data Exfiltration attacks into the live data stream, and the API will push them up into the dashboard UI instantly. Click any alert card to see the AI Explainability Playbook. Enjoy!
