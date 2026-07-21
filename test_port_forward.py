import pytest
import os
import time
import threading
import signal
from io import BytesIO
from unittest.mock import patch
from port_forward import app, DISCORD_WEBHOOK_FILE_NAME

# Patch signal.signal to ignore calls outside the main thread to prevent ValueError
original_signal = signal.signal
def mock_signal(signum, handler):
    if threading.current_thread() is threading.main_thread():
        return original_signal(signum, handler)
    return None
signal.signal = mock_signal

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

@pytest.fixture(autouse=True)
def setup_teardown():
    # Create dummy dwebhook.js to bypass interactive prompts
    dummy_webhook = "https://discord.com/api/webhooks/123/abc"
    with open(DISCORD_WEBHOOK_FILE_NAME, "w") as f:
        f.write(dummy_webhook)
    yield
    # Cleanup
    if os.path.exists(DISCORD_WEBHOOK_FILE_NAME):
        os.remove(DISCORD_WEBHOOK_FILE_NAME)

@patch('utils.requests.request')
def test_location_update_valid(mock_post, client):
    mock_post.return_value.status_code = 200
    valid_payload = {
        "username": "R4VEN",
        "content": "Test location update"
    }
    response = client.post('/location_update', json=valid_payload)
    assert response.status_code == 200
    assert response.data == b"OK"
    mock_post.assert_called_once()

@patch('port_forward.requests.post')
def test_location_update_invalid(mock_post, client):
    # Invalid payload based on validation rules (e.g. content > 2000 chars)
    invalid_payload = {
        "username": "R4VEN",
        "content": "a" * 2001
    }
    response = client.post('/location_update', json=invalid_payload)
    assert response.status_code == 400
    assert b"Invalid payload" in response.data
    mock_post.assert_not_called()

@patch('port_forward.requests.post')
def test_image_upload_valid(mock_post, client):
    mock_post.return_value.status_code = 200
    # Create a valid minimal JPEG image (magic bytes)
    valid_image_content = b'\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00`\x00`\x00\x00\xff\xdb\x00C\x00\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xc4\x00\x14\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xc4\x00\x14\x10\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xda\x00\x08\x01\x01\x00\x00?\x00\xd2\x7f\xff\xd9'
    data = {
        'image': (BytesIO(valid_image_content), 'test_image.jpg')
    }
    response = client.post('/image', data=data, content_type='multipart/form-data')
    assert response.status_code == 200
    assert b"saved and sent to Discord webhook" in response.data
    mock_post.assert_called_once()

@patch('port_forward.requests.post')
def test_image_upload_invalid_content(mock_post, client):
    # Invalid image content (no magic bytes)
    invalid_image_content = b'This is not a real image'
    data = {
        'image': (BytesIO(invalid_image_content), 'test_image.jpg')
    }
    response = client.post('/image', data=data, content_type='multipart/form-data')
    assert response.status_code == 400
    assert b"Invalid file content" in response.data
    mock_post.assert_not_called()

def test_dwebhook_js_removed(client):
    response = client.get('/dwebhook.js')
    assert response.status_code == 404
