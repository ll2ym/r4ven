import pytest
from port_forward import app
import os
import sys

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_dwebhook_forbidden(client):
    """Test that the /dwebhook.js endpoint returns a 403 Forbidden to prevent information disclosure."""
    response = client.get('/dwebhook.js')
    assert response.status_code == 403
    assert b"Forbidden" in response.data
