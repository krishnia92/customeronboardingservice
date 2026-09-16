## Configurations to run with WSO2 Identity Server Webhook

Name: Customer Onboarding Service (or any)

Endpoint: http://localhost:9090/webhookservice/wso2webhook (if WSO2 IS and the service are on the same machine/network — but if this is Asgardeo or any WSO2 IS instance that isn't on your machine, it can't reach localhost, so you'll need a public URL. Since you already have ngrok set up, that's the easy path: ngrok http 9090, then use the forwarding URL it gives you plus the path, e.g. https://<random-id>.ngrok-free.app/webhookservice/wso2webhook.)

Secret: Whatever value you set for webhookSecret in the service. 
  Right now config.bal defaults to abcd — for anything beyond a quick local test, generate a real random secret and set it both here in the WSO2 console and in the service's Config.toml as:

```ballerina
toml
webhookSecret = "your-real-shared-secret"
```

They have to match exactly, since the service recomputes the HMAC-SHA256 over the raw payload with this secret and compares it to the x-wso2-event-signature header WSO2 sends.

Events to subscribe: Based on what main.bal actually handles, select:
- Logins (for successful login events)
- User created
- User profile updated
- User enabled / User disabled
- User deleted
- User account locked / User account unlocked


# CustomerOnboardingService

A Ballerina HTTP service that receives **WSO2 Identity Server (Asgardeo/IS) event webhooks** and exposes a **user onboarding** endpoint. Built for demo purposes (e.g. Turkish Airlines demo) to show how a downstream system can react to identity events and receive provisioning requests.

## Entry point

- **Language/runtime:** Ballerina (Swan Lake)
- **Package:** `krishniandradi/customeronboardingservice` v0.1.0 (see `Ballerina.toml`)
- **Main file:** `main.bal`
- **Listener:** `http:Listener` on port **9090**
- **Service base path:** `/webhookservice`

Run it with:

```bash
bal run
```

(or `bal build` then `java -jar target/bin/customeronboardingservice.jar`). The service starts listening on `http://localhost:9090`.

## Configuration

`config.bal` declares one configurable value:

```ballerina
configurable string webhookSecret = "abcd";
```

This is the **shared secret** used to verify the HMAC-SHA256 signature WSO2 Identity Server sends on each webhook call. The default (`abcd`) is a placeholder for local demos — override it for anything beyond a laptop demo via a `Config.toml`:

```toml
webhookSecret = "your-real-shared-secret"
```

or the `BALCONFIGFILE` / env-var equivalent Ballerina supports.

## Endpoints

### 1. `POST /webhookservice/wso2webhook`

Receives event webhooks pushed by WSO2 Identity Server / Asgardeo (e.g. login, user lifecycle events).

**Security:** every request must carry an `x-wso2-event-signature` header. The service recomputes `sha256=<HMAC-SHA256(rawBody, webhookSecret) as hex>` and rejects the call with `401 Unauthorized` if it doesn't match the header. On success it logs the event and returns `200 OK`.

**Supported event types** (matched by key inside the `events` map):

| Event key suffix | Ballerina type |
|---|---|
| `.../loginSuccess` | `LoginSuccessEvent` |
| `.../userCreated` | `UserCreatedEvent` |
| `.../userProfileUpdated` | `UserProfileUpdatedEvent` |
| `.../userEnabled` | `UserEnabledEvent` |
| `.../userDisabled` | `UserDisabledEvent` |
| `.../userDeleted` | `UserDeletedEvent` |
| `.../userAccountLocked` | `UserAccountLockedEvent` |
| `.../userAccountUnlocked` | `UserAccountUnlockedEvent` |

Any other key is logged as `Unknown event type`. Currently the handler only **logs** the parsed details (user id, organization, claims, authentication methods, etc.) to the console — it doesn't persist or forward them, which makes it a good "watch what WSO2 sends" demo endpoint.

**Example request** (a `loginSuccess` event):

```bash
BODY='{
  "iss": "https://api.asgardeo.io/t/turkishairlines/o/token",
  "jti": "e9caa5c6-6b7a-4e59-8ffe-1f8e6f1a2b3c",
  "iat": 1694848212,
  "rci": "1",
  "events": {
    "https://schemas.identity.wso2.org/events/user/event-type/loginSuccess": {
      "user": {
        "id": "008bba85-451d-414b-87de-c03b5a1f4217",
        "claims": [
          { "uri": "http://wso2.org/claims/username", "value": "johndoe" }
        ],
        "organization": {
          "id": "10084a8d-113f-4211-a0d5-efe36b082211",
          "name": "TurkishAirlines",
          "orgHandle": "turkishairlines",
          "depth": 0
        },
        "ref": "/t/turkishairlines/scim2/Users/008bba85-451d-414b-87de-c03b5a1f4217"
      },
      "tenant": { "id": "1", "name": "carbon.super" },
      "organization": {
        "id": "10084a8d-113f-4211-a0d5-efe36b082211",
        "name": "TurkishAirlines",
        "orgHandle": "turkishairlines",
        "depth": 0
      },
      "userStore": { "id": "PRIMARY", "name": "PRIMARY" },
      "application": { "id": "8b6417b0-4b1e-4a1a-9e2a-1c2d3e4f5a6b", "name": "Turkish Airlines Portal" },
      "authenticationMethods": ["BasicAuthenticator"]
    }
  }
}'

SIGNATURE="sha256=$(echo -n "$BODY" | openssl dgst -sha256 -hmac "abcd" | sed 's/^.* //')"

curl -X POST http://localhost:9090/webhookservice/wso2webhook \
  -H "Content-Type: application/json" \
  -H "x-wso2-event-signature: $SIGNATURE" \
  -d "$BODY"
```

**Example responses:**

- Valid signature → `200 OK` (empty body). Console logs:
  ```
  ✓ Signature verified successfully.
  Received WSO2 Identity Server webhook
  Issuer: https://api.asgardeo.io/t/turkishairlines/o/token
  Event ID: e9caa5c6-6b7a-4e59-8ffe-1f8e6f1a2b3c
  Event Type: https://schemas.identity.wso2.org/events/user/event-type/loginSuccess
  Processing Login Success Event
  User ID: 008bba85-451d-414b-87de-c03b5a1f4217
  Organization: TurkishAirlines
  Application: Turkish Airlines Portal
  Authentication Methods: [BasicAuthenticator]
  Claim - http://wso2.org/claims/username: johndoe
  ```
- Invalid/missing signature → `401 Unauthorized`, logs `❌ Invalid signature. Webhook rejected.`

### 2. `POST /webhookservice/useronboarding`

Accepts a SCIM2-style user payload (e.g. from a provisioning/onboarding flow) and logs the onboarding details. No signature check on this endpoint.

**Example request:**

```bash
curl -X POST http://localhost:9090/webhookservice/useronboarding \
  -H "Content-Type: application/json" \
  -d '{
    "schemas": [
      "urn:ietf:params:scim:schemas:core:2.0:User",
      "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
    ],
    "name": { "givenName": "John", "familyName": "Doe" },
    "userName": "johndoe",
    "password": "TempPass123!",
    "emails": [
      { "value": "john.doe@turkishairlines.com", "type": "work" }
    ],
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
      "employeeNumber": "TA-10234",
      "manager": { "value": "9911-manager-id" },
      "organization": "Turkish Airlines"
    }
  }'
```

**Example response:** `200 OK` (empty body). Console logs the username, name, password (as received — see Security notes below), emails, employee number, manager and organization.

## What this project can do (summary)

- Stand up a lightweight HTTP receiver for WSO2 Identity Server / Asgardeo event webhooks, useful for demos where you want to show identity events (login, user created/updated/enabled/disabled/deleted/locked/unlocked) flowing out of WSO2 in real time.
- Verify webhook authenticity via HMAC-SHA256 signature checking, mirroring how a real downstream integration would validate WSO2's webhook calls.
- Accept a SCIM-style "new hire" / onboarding payload on a separate endpoint, useful for demoing an outbound provisioning call (e.g. WSO2 → downstream HR/IT system, or the reverse).
- Currently logs everything to the console rather than persisting/forwarding — it's a visibility/demo layer, not a production integration.

## Project structure

```
customeronboardingservice/
├── main.bal            # HTTP listener + both resource functions (entry point)
├── types.bal           # Record types for WSO2 webhook events + SCIM payload
├── config.bal          # configurable webhookSecret
├── Ballerina.toml       # package metadata (org: krishniandradi)
├── agents.bal           # empty — placeholder
├── automation.bal       # empty — placeholder
├── connections.bal      # empty — placeholder
├── data_mappings.bal    # empty — placeholder
├── functions.bal        # empty — placeholder
└── target/              # build output (compiled jar, etc.)
```

The five empty `.bal` files (`agents`, `automation`, `connections`, `data_mappings`, `functions`) are unused placeholders — likely scaffolding for future extensions (e.g. splitting logic out of `main.bal`, adding an integration/automation layer). Nothing currently references them.

## Security notes (before using beyond a local demo)

- Replace the default `webhookSecret` ("abcd") with a real shared secret configured on the WSO2 Identity Server webhook side.
- The `useronboarding` endpoint currently logs the plaintext password from the payload (`io:println("Password: ", userPassword)`) — remove/redact this before any non-local use.
- Neither endpoint currently authenticates the caller of `useronboarding`, and payloads/events are logged but not persisted anywhere.




Foll
