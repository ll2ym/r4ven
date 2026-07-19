import threading
import time
import requests
import os
import sys

# Mock dwebhook.js in current directory
with open("dwebhook.js", "w") as f:
    f.write("https://discord.com/api/webhooks/123456789/dummywebhookurl")

# Patch signal to do nothing when called from a thread
import signal
original_signal = signal.signal
def mock_signal(sig, handler):
    if threading.current_thread() is threading.main_thread():
        original_signal(sig, handler)
    else:
        pass
signal.signal = mock_signal

def run_app():
    from port_forward import app, args
    # Use dummy target folder for utils.check_and_get_webhook_url (os.getcwd())
    app.run(host="127.0.0.1", port=8001, debug=False)

thread = threading.Thread(target=run_app, daemon=True)
thread.start()
time.sleep(2) # Give server time to start

url = "http://127.0.0.1:8001/location_update"

# Valid payload
valid_payload = {
    "username": "TestBot",
    "content": "Valid test content",
    "embeds": [{"title": "Test Title", "description": "Test description"}]
}
print("Sending valid payload...")
try:
    response = requests.post(url, json=valid_payload, timeout=2)
    print(f"Valid payload response: {response.status_code}")
    assert response.status_code == 200, f"Expected 200, got {response.status_code}"
except requests.exceptions.RequestException as e:
    print(f"Error testing valid payload: {e}")
    sys.exit(1)

# Invalid payload (content too long)
invalid_payload = {
    "username": "EvilBot",
    "content": "A" * 2001
}
print("Sending invalid payload...")
try:
    response = requests.post(url, json=invalid_payload, timeout=2)
    print(f"Invalid payload response: {response.status_code}")
    assert response.status_code == 400, f"Expected 400, got {response.status_code}"
except requests.exceptions.RequestException as e:
    print(f"Error testing invalid payload: {e}")
    sys.exit(1)

print("All tests passed!")
os.remove("dwebhook.js")
sys.exit(0)
