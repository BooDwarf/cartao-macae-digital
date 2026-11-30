from __future__ import annotations

from fastapi.testclient import TestClient


def test_simulator_root_returns_200_html(client: TestClient) -> None:
    response = client.get("/simulator/")

    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert "Cartão Macaé Digital" in response.text
    assert "Setup Rápido de Demo" in response.text
