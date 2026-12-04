# SecureTasks

## Secure AWS Serverless Task Management API

A security-focused serverless task management application built on
Amazon Web Services (AWS). The project demonstrates authenticated API
development, user-level data isolation, signed pagination,
least-privilege access, centralized logging, operational monitoring, and
management-event auditing.

> **Project status:** Security-focused portfolio project. It is not
> represented as production-certified or independently
> penetration-tested.

## Table of Contents

-   [Project Overview](#project-overview)
-   [Architecture](#architecture)
-   [AWS Services and Technologies](#aws-services-and-technologies)
-   [Security Implementation](#security-implementation)
-   [Authentication and
    Authorization](#authentication-and-authorization)
-   [Multi-User Data Isolation](#multi-user-data-isolation)
-   [Secure Pagination](#secure-pagination)
-   [Logging, Monitoring, and
    Auditing](#logging-monitoring-and-auditing)
-   [Security Testing and Results](#security-testing-and-results)
-   [Project Structure](#project-structure)
-   [Configuration and Deployment](#configuration-and-deployment)
-   [Security Considerations and
    Limitations](#security-considerations-and-limitations)
-   [Future Improvements](#future-improvements)
-   [Author](#author)

## Project Overview

SecureTasks exposes an HTTP API that allows authenticated users to
create, retrieve, update, and delete tasks. Amazon Cognito provides user
authentication, while an Amazon API Gateway JWT authorizer protects the
API routes.

A central security requirement is that users can access only their own
tasks. The Lambda backend derives the owner identity from the validated
Cognito JWT claims and enforces ownership during task operations. Amazon
DynamoDB stores task records and provides an owner-based Global
Secondary Index (GSI) for listing a user's tasks.

The application also implements HMAC-SHA256-signed pagination tokens,
input validation, structured application logging, API access logging,
CloudWatch alarms, SNS email notifications, and CloudTrail
management-event auditing.

### Project Objectives

-   Build a serverless HTTP API using API Gateway and AWS Lambda.
-   Authenticate users with Amazon Cognito.
-   Require JWT authorization on all API routes.
-   Enforce user-level data isolation.
-   Protect pagination cursors with HMAC-SHA256 signatures.
-   Store the pagination signing secret in AWS Secrets Manager.
-   Validate request data and return consistent error responses.
-   Apply API Gateway throttling.
-   Centralize application and API access logs.
-   Monitor operational metrics with CloudWatch dashboards and alarms.
-   Record AWS management activity with CloudTrail.

### Key Features

  Feature                     Implementation
  --------------------------- ---------------------------------------------------
  API                         Amazon API Gateway HTTP API
  Backend                     AWS Lambda using Python
  Authentication              Amazon Cognito
  API authorization           API Gateway JWT authorizer
  Database                    Amazon DynamoDB
  User isolation              Cognito subject (`sub`) and DynamoDB `OwnerIndex`
  Pagination integrity        HMAC-SHA256-signed continuation tokens
  Secret storage              AWS Secrets Manager
  Logging and monitoring      Amazon CloudWatch
  Notifications               Amazon SNS email subscription
  Management-event auditing   AWS CloudTrail with S3 log delivery

## Architecture

SecureTasks uses managed AWS services for authentication, API routing,
backend execution, data storage, monitoring, notifications, and audit
logging.

### High-Level Architecture

``` mermaid
flowchart TD
    A["User / Python authentication client"]
    B["Amazon Cognito"]
    C["API Gateway HTTP API"]
    D["JWT authorizer"]
    E["AWS Lambda: SecureTasksApi"]
    F["Amazon DynamoDB: SecureTasks"]
    G["AWS Secrets Manager"]
    H["Amazon CloudWatch"]
    I["Amazon SNS: email alerts"]
    J["AWS CloudTrail"]
    K["Amazon S3: audit logs"]

    A -->|"OAuth authorization code + PKCE"| B
    B -->|"Tokens"| A
    A -->|"Bearer access token"| C
    C --> D
    D -->|"Authorized request"| E
    E -->|"Task read / write"| F
    E -->|"Retrieve HMAC secret"| G
    E -->|"Application logs"| H
    C -->|"API access logs"| H
    H -->|"Alarm notifications"| I
    J -->|"Management-event log delivery"| K
```

### Request Processing Flow

1.  The Python client starts an OAuth 2.0 Authorization Code Grant flow
    with PKCE.
2.  The user signs in through the Cognito hosted sign-in experience.
3.  Cognito returns tokens to the local callback handled by the Python
    client.
4.  The client sends an API request with the access token in the
    `Authorization: Bearer` header.
5.  API Gateway's JWT authorizer validates the token against the
    configured issuer and audience.
6.  API Gateway invokes the Lambda integration after authorization
    succeeds.
7.  Lambda extracts the authenticated user's Cognito subject (`sub`)
    from the API Gateway authorizer claims.
8.  Lambda performs the requested operation against DynamoDB, enforcing
    the authenticated user's ownership.
9.  For paginated requests, Lambda validates or creates an
    HMAC-SHA256-signed continuation token using a secret retrieved from
    Secrets Manager.
10. CloudWatch receives application and API access logs. CloudWatch
    alarms can publish notifications through SNS.
11. CloudTrail records configured AWS management events and delivers
    audit logs to S3.

### API Routes

All four routes require JWT authorization.

  -----------------------------------------------------------------------
  Method                  Route                   Purpose
  ----------------------- ----------------------- -----------------------
  `POST`                  `/tasks`                Create a task

  `GET`                   `/tasks`                List the authenticated
                                                  user's tasks or
                                                  retrieve a task using
                                                  the `taskId` query
                                                  parameter

  `PUT`                   `/tasks`                Update a task using the
                                                  `taskId` query
                                                  parameter

  `DELETE`                `/tasks`                Delete a task using the
                                                  `taskId` query
                                                  parameter
  -----------------------------------------------------------------------

Task IDs for individual operations are supplied as query parameters. The
API returns JSON responses.

## AWS Services and Technologies

  -----------------------------------------------------------------------
  Service / Technology                Role in the project
  ----------------------------------- -----------------------------------
  Amazon Cognito                      User pool and hosted sign-in

  Amazon API Gateway HTTP API         API entry point and JWT
                                      authorization

  AWS Lambda                          Serverless Python application logic

  Amazon DynamoDB                     Task storage and owner-based
                                      queries

  AWS Secrets Manager                 Storage of the pagination HMAC
                                      secret

  AWS Identity and Access Management  Lambda execution role and scoped
  (IAM)                               permissions

  Amazon CloudWatch Logs              Lambda and API access logs

  Amazon CloudWatch dashboard and     Operational visibility and alerting
  alarms

  Amazon SNS                          Email alarm notifications

  AWS CloudTrail                      AWS management-event auditing

  Amazon S3                           CloudTrail log storage

  Python                              Authentication client and Lambda
                                      application

  PowerShell                          Local API testing

  Git and GitHub                      Source control and project hosting
  -----------------------------------------------------------------------

**Deployment region:** `us-east-2` (US East --- Ohio).

## Security Implementation

Security controls are applied across authentication, authorization, data
access, secret management, input handling, and monitoring.

1.  **Authentication and authorization:** Cognito authentication and API
    Gateway JWT authorization.
2.  **Multi-user data isolation:** Ownership enforcement using the
    authenticated Cognito subject.
3.  **Secure pagination:** HMAC-SHA256-signed continuation tokens.
4.  **IAM access control:** A dedicated Lambda execution role with
    resource-scoped permissions.
5.  **Data protection:** DynamoDB encryption at rest and deletion
    protection; protected S3 audit-log storage.
6.  **Input validation:** Validation of task names, task IDs, statuses,
    and pagination tokens.
7.  **API throttling:** API Gateway rate and burst limits.
8.  **Secure logging:** Structured logs designed to avoid recording
    credentials, tokens, request bodies, or secret values.

### IAM Access Control

The Lambda function uses a dedicated execution role named
`SecureTasksLambdaRole`.

The role includes:

-   `AWSLambdaBasicExecutionRole` for basic Lambda logging permissions.
-   DynamoDB permissions scoped to the `SecureTasks` table and its
    `OwnerIndex` index.
-   `secretsmanager:GetSecretValue` permission scoped to the pagination
    secret.

The application does not require broad DynamoDB permissions for its
normal task operations.

### Data Protection

-   The DynamoDB table uses AWS-owned encryption keys for encryption at
    rest.
-   DynamoDB deletion protection is enabled.
-   DynamoDB point-in-time recovery was left disabled as a
    cost-conscious project decision.
-   S3 Block Public Access is enabled on the CloudTrail log bucket.
-   The CloudTrail bucket uses default server-side encryption with
    Amazon S3 managed keys (SSE-S3).
-   S3 Bucket Versioning is enabled for CloudTrail log objects.

### Input Validation and Error Handling

The Lambda backend validates input before performing database
operations.

Implemented validation includes:

-   `taskName` must be a string.
-   Task names cannot be empty or whitespace-only.
-   Task names cannot exceed 100 characters.
-   `taskId` must use the expected UUID format.
-   Task status must be one of `PENDING`, `IN_PROGRESS`, or `COMPLETED`.
-   Pagination tokens are checked for valid structure, fields, length,
    signature, and owner.

Invalid input returns HTTP 400. Unavailable or non-owned task records
return HTTP 404. Unexpected application errors return a generic HTTP 500
response rather than exposing internal exception details.

### API Throttling

API Gateway route throttling is configured with:

-   Rate limit: 10 requests per second.
-   Burst limit: 20 requests.

These are best-effort token-bucket throttling settings, not strict
request caps or a complete denial-of-service protection strategy.

## Authentication and Authorization

Amazon Cognito authenticates users, and API Gateway's JWT authorizer
protects all four API routes.

### Authentication Flow

The local Python authentication client uses the OAuth 2.0 Authorization
Code Grant with Proof Key for Code Exchange (PKCE).

1.  The client generates a cryptographically random PKCE code verifier.
2.  It derives a SHA-256 code challenge.
3.  The client generates a random `state` value.
4.  The browser opens the Cognito hosted sign-in page.
5.  The user authenticates with Cognito.
6.  Cognito redirects the browser to the configured local callback
    endpoint.
7.  The client exchanges the authorization code and PKCE verifier for
    tokens.
8.  The client saves the returned tokens locally.

The Cognito app client is configured as a public client without a client
secret. Local token files are excluded from Git using `.gitignore` and
must never be committed.

### API Authorization

The API Gateway JWT authorizer is configured with:

-   Identity source: `$request.header.Authorization`.
-   Issuer: the Cognito User Pool issuer URL.
-   Audience: the Cognito app client ID.

The client sends the access token using the Bearer scheme:

``` http
Authorization: Bearer <access-token>
```

Requests without a valid token are rejected with HTTP 401 before the
Lambda backend processes the request.

### User Identity

After JWT validation, Lambda extracts the Cognito subject (`sub`) from:

`event.requestContext.authorizer.jwt.claims.sub`

This authenticated identity is used as the owner identifier for task
operations. The backend does not trust a user-supplied owner value to
determine access permissions.

## Multi-User Data Isolation

A primary security requirement is preventing users from accessing or
manipulating tasks belonging to other users.

### DynamoDB Data Model

The `SecureTasks` table uses:

-   Partition key: `taskId` (String).
-   Global Secondary Index: `OwnerIndex`.
-   GSI partition key: `owner` (String).
-   GSI sort key: `createdAt` (String).
-   GSI projection: All.

Each task stores the authenticated Cognito subject as its `owner`.

### Ownership Enforcement

  -----------------------------------------------------------------------
  Operation                           Ownership enforcement
  ----------------------------------- -----------------------------------
  Create                              Owner is assigned from the
                                      authenticated Cognito identity

  Retrieve one task                   Retrieved record is checked against
                                      the authenticated owner

  List tasks                          Query is restricted to the
                                      authenticated owner through
                                      `OwnerIndex`

  Update                              DynamoDB condition checks that the
                                      task exists and belongs to the
                                      authenticated owner

  Delete                              DynamoDB condition checks that the
                                      task exists and belongs to the
                                      authenticated owner
  -----------------------------------------------------------------------

Unauthorized cross-user operations return HTTP 404 with a generic
task-not-found response. This avoids disclosing whether another user's
task exists.

### Multi-User Security Test

Two Cognito test users were used to validate isolation.

-   User A created and managed their own tasks.
-   User B retrieved only their own tasks.
-   User B attempted to retrieve User A's task.
-   User B attempted to update User A's task.
-   User B attempted to delete User A's task.

The cross-user GET, PUT, and DELETE attempts returned HTTP 404. User A
subsequently retrieved the original task successfully, confirming that
the failed cross-user deletion did not remove the record.

## Secure Pagination

SecureTasks supports paginated task retrieval using DynamoDB's
`LastEvaluatedKey` and `ExclusiveStartKey`.

### Pagination Behavior

-   Default page size: 50 tasks.
-   Maximum page size: 50 tasks.
-   Minimum page size: 1 task.
-   Results are ordered by `createdAt` in descending order.
-   Continuation cursors are returned through a `nextToken` response
    field.
-   The final page has no continuation token when no further results
    remain.

### Token Protection

The DynamoDB continuation key is serialized as JSON and encoded using
URL-safe Base64. The encoded payload is signed using HMAC-SHA256.

The token format is `payload.signature`.

When a continuation token is received, the backend:

1.  Validates the token's structure and maximum length.
2.  Decodes the payload.
3.  Validates the required cursor fields.
4.  Retrieves the HMAC signing secret from AWS Secrets Manager.
5.  Recalculates the signature.
6.  Compares the calculated signature with the supplied signature.
7.  Verifies that the cursor belongs to the authenticated user.
8.  Uses the validated cursor as DynamoDB's `ExclusiveStartKey`.

Modified or invalid signatures are rejected with HTTP 400.

### Secret Management

The HMAC signing secret is stored in AWS Secrets Manager. The Lambda
execution role can retrieve only the configured pagination secret.

The secret is cached within a Lambda execution environment after
retrieval to avoid repeated Secrets Manager calls during that
environment's lifetime.

**Security properties:** HMAC-SHA256 provides integrity and
authenticity. Base64 is encoding, not encryption. Pagination payload
contents should not be treated as confidential.

## Logging, Monitoring, and Auditing

Amazon CloudWatch and AWS CloudTrail support operational monitoring and
security auditing.

### CloudWatch Logs

Two log groups are configured:

  Log group                          Purpose                   Retention
  ---------------------------------- ------------------------- -----------
  `/aws/lambda/SecureTasksApi`       Lambda application logs   7 days
  `/aws/apigateway/SecureTasksAPI`   API Gateway access logs   7 days

Lambda structured JSON logging records application events, outcomes,
HTTP status codes, and request metadata. API Gateway access logging
records request metadata such as request ID, HTTP method, route, status
code, response latency, source IP, and user agent.

The configured log formats do not intentionally include Authorization
headers, JWTs, request bodies, or secret values.

### CloudWatch Dashboard

The `SecureTasks-Monitoring` dashboard contains widgets for:

-   Lambda invocations.
-   Lambda errors.
-   Lambda execution duration.
-   API Gateway request count.
-   API Gateway 4XX responses.
-   API Gateway 5XX responses.
-   API Gateway latency.

### CloudWatch Alarms and SNS

Three operational alarms were configured:

  --------------------------------------------------------------------------------
  Alarm                            Metric                  Condition
  -------------------------------- ----------------------- -----------------------
  `SecureTasks-API-5XX-Errors`     API Gateway 5XX errors  Greater than 0

  `SecureTasks-Lambda-Errors`      Lambda errors           Greater than 0

  `SecureTasks-Lambda-Throttles`   Lambda throttles        Greater than 0
  --------------------------------------------------------------------------------

The alarms use five-minute evaluation periods and notify the
`SecureTasks-Alerts` SNS topic. Email notification delivery was tested
successfully.

### AWS CloudTrail

A multi-region management-event trail named
`SecureTasks-Management-Trail` records read and write management events
and delivers logs to S3.

Configuration includes:

-   Multi-region trail.
-   Read and write management events.
-   S3 log delivery.
-   Log file validation enabled.
-   S3 Block Public Access enabled.
-   SSE-S3 default encryption.
-   S3 Bucket Versioning enabled.

CloudTrail data events and Insights were not enabled. CloudTrail records
configured AWS management activity; it does not record every
application-level task operation.

## Security Testing and Results

Testing used PowerShell HTTP requests, two Cognito test users, API
responses, and AWS CloudWatch logs.

### Authentication Testing

  Test                                     Expected result       Observed result
  ---------------------------------------- --------------------- -----------------
  Request without an authorization token   HTTP 401              Passed
  Request with a valid User A token        Successful response   Passed
  Request with a valid User B token        Successful response   Passed

### Multi-User Isolation Testing

  -----------------------------------------------------------------------
  Test                    Expected result         Observed result
  ----------------------- ----------------------- -----------------------
  User A lists tasks      Only User A's tasks     5 tasks retrieved

  User B lists tasks      Only User B's tasks     1 task retrieved

  User B retrieves User   HTTP 404                Passed
  A's task

  User B updates User A's HTTP 404                Passed
  task

  User B deletes User A's HTTP 404                Passed
  task

  User A retrieves        Original task remains   Passed
  original task after     accessible
  failed deletion
  -----------------------------------------------------------------------

CloudWatch Logs Insights was also used to locate
`task_not_found_or_not_owned` events associated with cross-user access
attempts.

### Pagination Testing

Pagination was tested with a page size of one, including retrieval of
subsequent pages. Additional testing confirmed that a modified token
signature was rejected with HTTP 400.

A separate test retrieved five tasks with a page size of two:

  Page          Tasks returned
  ----------- ----------------
  Page 1                     2
  Page 2                     2
  Page 3                     1
  **Total**              **5**

The final page returned no continuation token.

### Input Validation Testing

Tests covered:

-   Empty task names.
-   Whitespace-only task names.
-   Non-string task names.
-   Task names exceeding 100 characters.
-   Task names containing exactly 100 characters.
-   Invalid task UUIDs.
-   Missing task IDs.
-   Invalid task statuses.

Invalid input was rejected with HTTP 400, while valid input was
accepted.

### Operational Monitoring Testing

The three configured CloudWatch alarms were checked following regression
testing and showed an OK state at the time of verification. SNS email
notification delivery was also tested successfully.

### Testing Limitations

These tests demonstrate the behavior of the application under the tested
conditions. They do not constitute a comprehensive penetration test,
independent security audit, load test, or formal compliance assessment.

## Project Structure

``` text
SecureTasks/
â”œâ”€â”€ lambda/
â”‚   â””â”€â”€ lambda_function.py
â”œâ”€â”€ app.py
â”œâ”€â”€ .env.example
â”œâ”€â”€ .gitignore
â””â”€â”€ README.md
```

  -----------------------------------------------------------------------
  File                                Description
  ----------------------------------- -----------------------------------
  `app.py`                            Local Python Cognito authentication
                                      client using PKCE

  `lambda/lambda_function.py`         Lambda backend for task operations
                                      and security controls

  `.env.example`                      Example local configuration
                                      template

  `.gitignore`                        Excludes local virtual
                                      environments, token files, and
                                      environment files

  `README.md`                         Project documentation
  -----------------------------------------------------------------------

## Configuration and Deployment

The repository contains application source code and a configuration
example. It does **not** contain an automated infrastructure-as-code
deployment template. AWS resources must be provisioned and configured
separately before the application can run in another AWS account.

### Prerequisites

-   An AWS account and a Region where the required services are
    available.
-   Python 3.13 or a compatible version for the local authentication
    client.
-   Git.
-   An Amazon Cognito User Pool and public app client.
-   An Amazon DynamoDB table and `OwnerIndex` GSI.
-   An AWS Lambda function and execution role.
-   An AWS Secrets Manager pagination secret.
-   An Amazon API Gateway HTTP API with a JWT authorizer and the four
    routes.
-   CloudWatch log groups, dashboard, and alarms.
-   An SNS topic and confirmed email subscription.
-   A CloudTrail trail and S3 destination bucket.

### Clone the Repository

The GitHub repository is currently private, so the user cloning it must
have repository access.

``` powershell
git clone https://github.com/Davinstinct/SecureTasks.git
cd SecureTasks
```

### Set Up the Local Authentication Client

Create and activate a virtual environment:

``` powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

Install the local client's dependency:

``` powershell
pip install requests
```

### Configure Cognito Environment Variables

The `.env.example` file documents the configuration variables used by the project. It is a reference template and is not automatically loaded by the Python client. The following PowerShell commands set the variables in the current terminal session.

Set the Cognito app client and hosted UI domain in the PowerShell
session:

``` powershell
$env:AWS_REGION = "us-east-2"
$env:COGNITO_CLIENT_ID = "YOUR_COGNITO_APP_CLIENT_ID"
$env:COGNITO_DOMAIN = "https://YOUR_COGNITO_DOMAIN.auth.us-east-2.amazoncognito.com"
$env:REDIRECT_URI = "http://localhost:3000/callback"
```

Replace the example values with the values from your own Cognito
configuration. Do not commit real credentials, access tokens, or secret
values.

Run the authentication client:

``` powershell
python app.py
```

The browser opens the Cognito hosted sign-in page. After successful
authentication, the local client handles the callback and exchanges the
authorization code using PKCE.

The Cognito app client must allow the configured callback URL and
authorization-code grant. The local callback server must be able to
listen on the configured port.

### Lambda Configuration

The Lambda function requires these environment variables:

  -----------------------------------------------------------------------
  Variable                            Description
  ----------------------------------- -----------------------------------
  `TABLE_NAME`                        DynamoDB table name

  `PAGINATION_SECRET_ARN`             ARN of the Secrets Manager
                                      pagination secret
  -----------------------------------------------------------------------

The Lambda execution role requires the DynamoDB, Secrets Manager, and
basic CloudWatch logging permissions used by the application.

### Runtime and Deployment Notes

The local authentication client was developed and tested with Python
3.13.7. The deployed Lambda function was configured with the Python 3.15
runtime.

The Lambda handler is `lambda_function.lambda_handler`. The deployment
package and Lambda configuration must be set up in the target AWS
environment. The repository does not currently automate these AWS
deployment steps.

## Security Considerations and Limitations

SecureTasks is a learning and portfolio project, not a
production-certified service.

Known limitations and considerations include:

-   DynamoDB point-in-time recovery is disabled.
-   CloudWatch log retention is seven days.
-   CloudTrail data events are not enabled.
-   API throttling is a basic control and is not a complete
    abuse-prevention strategy.
-   Pagination signing secrets are cached within Lambda execution
    environments; automated key rotation has not been implemented.
-   Base64 pagination payloads are not encrypted.
-   No automated infrastructure-as-code deployment is included.
-   No formal penetration test or independent security assessment has
    been performed.
-   The repository does not contain a complete automated test suite.
-   Deployment instructions describe the required configuration but do
    not automate resource creation.

## Future Improvements

Potential enhancements include:

-   Infrastructure as Code using AWS SAM, AWS CDK, or Terraform.
-   Automated unit and integration testing.
-   CI/CD using GitHub Actions.
-   Automated dependency and vulnerability scanning.
-   Pagination signing-key rotation.
-   DynamoDB point-in-time recovery and documented backup procedures.
-   Improved disaster recovery planning.
-   More comprehensive API abuse detection.
-   Additional security dashboards and alerting.
-   Automated deployment and teardown scripts.
-   Independent penetration testing.

## Author

**David Solola**

Cybersecurity and Network Engineering

GitHub: [@Davinstinct](https://github.com/Davinstinct)
