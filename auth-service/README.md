# Auth Service

A standalone authentication and authorisation microservice built with **Spring Boot** and **Spring Security**. Implements stateless JWT-based auth with access tokens, refresh tokens, and role-based access control (RBAC).

## Tech Stack

- **Java 17** + **Spring Boot 3.2**
- **Spring Security** — filter chain, stateless session
- **JWT (jjwt)** — access tokens (15 min) + refresh tokens (7 days)
- **Spring Data JPA** + **PostgreSQL**
- **BCrypt** — password hashing (strength 12)
- **JUnit 5** + **Mockito** — unit testing

## Security Design

```
POST /login → validate credentials → issue access token (15min) + refresh token (7d)
                                          ↓
Subsequent requests: Authorization: Bearer <access_token>
                                          ↓
                              JwtAuthFilter validates token
                                          ↓
                          SecurityContext populated with user + role

Token expired → POST /refresh with refresh token → new access token issued
                                                  → old refresh token revoked
```

## Running Locally

```bash
# Start PostgreSQL
docker run -d -e POSTGRES_DB=auth_db -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:15-alpine

# Run the app
mvn spring-boot:run
```

## API Endpoints

| Method | Endpoint | Auth Required | Description |
|--------|----------|--------------|-------------|
| POST | `/api/v1/auth/register` | No | Register new user |
| POST | `/api/v1/auth/login` | No | Login and get tokens |
| POST | `/api/v1/auth/refresh` | No | Refresh access token |
| POST | `/api/v1/auth/validate` | Bearer token | Validate token |
| POST | `/api/v1/auth/logout` | Bearer token | Revoke all tokens |

## Example Requests

### Register
```bash
curl -X POST http://localhost:8081/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "firstName": "Kush",
    "lastName": "Nirban",
    "email": "kush@example.com",
    "password": "SecurePass1!"
  }'
```

### Login
```bash
curl -X POST http://localhost:8081/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "kush@example.com", "password": "SecurePass1!"}'
```

### Response
```json
{
  "accessToken": "eyJhbGciOiJIUzI1NiJ9...",
  "refreshToken": "eyJhbGciOiJIUzI1NiJ9...",
  "tokenType": "Bearer",
  "expiresIn": 900,
  "user": {
    "id": 1,
    "email": "kush@example.com",
    "firstName": "Kush",
    "lastName": "Nirban",
    "role": "USER"
  }
}
```

## Running Tests
```bash
mvn test
```

## Integration with Order Management System

This service acts as the auth layer for the Order Management System. OMS validates incoming JWTs by calling the `/api/v1/auth/validate` endpoint before processing requests.
