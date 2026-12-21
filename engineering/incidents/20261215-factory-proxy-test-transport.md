# Factory proxy test dropped the injected transport

On 15 December 2026 the packet client test used the loopback host configured for the lab. The test helper accepted the injected HTTP client but omitted it when it built the proxy. The proxy could therefore use its default transport. Three requests used synthetic file data and a fixture credential. The client received no successful response. Delivery beyond loopback is unconfirmed.

The helper now forwards the client. The test checks its identity before it starts the proxy. The in-memory client cannot open a connection. The test also blocks construction of the default HTTP client. Use both checks before starting a service in a test that uses a deployed host name.
