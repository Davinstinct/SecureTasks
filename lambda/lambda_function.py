import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import uuid

from datetime import datetime, timezone

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError


# --------------------------------------------------
# LOGGING CONFIGURATION
# --------------------------------------------------

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def log_event(event_name, context=None, event=None, status_code=None,
              outcome=None, **details):
    """
    Write one structured JSON application event to CloudWatch.
    Never pass passwords, JWTs, request bodies, or pagination secrets here.
    """
    request_context = (event or {}).get("requestContext", {})
    http_context = request_context.get("http", {})

    record = {
        "event": event_name,
        "requestId": getattr(context, "aws_request_id", None)
        or request_context.get("requestId"),
        "method": (event or {}).get("httpMethod")
        or http_context.get("method"),
        "routeKey": request_context.get("routeKey"),
        "statusCode": status_code,
        "outcome": outcome,
    }

    # Add only explicitly supplied, non-sensitive details.
    record.update(details)

    logger.info(json.dumps(
        {key: value for key, value in record.items() if value is not None},
        separators=(",", ":"),
        default=str,
    ))


# --------------------------------------------------
# AWS CLIENTS AND RESOURCES
# --------------------------------------------------

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(os.environ["TABLE_NAME"])

secrets_client = boto3.client("secretsmanager")

PAGINATION_SECRET_ARN = os.environ["PAGINATION_SECRET_ARN"]
_pagination_secret = None


# --------------------------------------------------
# RETRIEVE PAGINATION SECRET
# --------------------------------------------------

def get_pagination_secret():
    global _pagination_secret

    if _pagination_secret is None:
        result = secrets_client.get_secret_value(
            SecretId=PAGINATION_SECRET_ARN
        )
        _pagination_secret = result["SecretString"]

    return _pagination_secret


# --------------------------------------------------
# STANDARD API RESPONSE
# --------------------------------------------------

def response(status_code, body, event=None, context=None,
             event_name="api_response", outcome=None, **details):
    if outcome is None:
        if status_code >= 500:
            outcome = "error"
        elif status_code >= 400:
            outcome = "rejected"
        else:
            outcome = "success"

    log_event(
        event_name=event_name,
        context=context,
        event=event,
        status_code=status_code,
        outcome=outcome,
        **details,
    )

    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json"
        },
        "body": json.dumps(body)
    }


# --------------------------------------------------
# REQUEST BODY VALIDATION
# --------------------------------------------------

def parse_body(event):
    body = event.get("body") or "{}"

    if isinstance(body, str):
        body = json.loads(body)

    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object")

    return body


# --------------------------------------------------
# TASK NAME VALIDATION
# --------------------------------------------------

def validate_task_name(task_name):
    if not isinstance(task_name, str):
        raise ValueError("taskName must be a string")

    task_name = task_name.strip()

    if not task_name:
        raise ValueError("taskName cannot be empty")

    if len(task_name) > 100:
        raise ValueError("taskName cannot exceed 100 characters")

    return task_name


# --------------------------------------------------
# TASK ID VALIDATION
# --------------------------------------------------

def validate_task_id(task_id):
    if not isinstance(task_id, str):
        raise ValueError("taskId must be a string")

    try:
        parsed_id = uuid.UUID(task_id)
    except (ValueError, AttributeError, TypeError):
        raise ValueError("Invalid taskId format")

    if str(parsed_id) != task_id.lower():
        raise ValueError("Invalid taskId format")

    return task_id


# --------------------------------------------------
# AUTHENTICATED USER IDENTIFICATION
# --------------------------------------------------

def get_authenticated_user(event):
    claims = (
        event.get("requestContext", {})
        .get("authorizer", {})
        .get("jwt", {})
        .get("claims", {})
    )

    return claims.get("sub")


# --------------------------------------------------
# ENCODE SIGNED PAGINATION TOKEN
# --------------------------------------------------

def encode_next_token(last_evaluated_key):
    if not last_evaluated_key:
        return None

    secret = get_pagination_secret().encode("utf-8")

    key_json = json.dumps(
        last_evaluated_key,
        separators=(",", ":"),
    )

    payload = base64.urlsafe_b64encode(
        key_json.encode("utf-8")
    ).decode("utf-8")

    signature = hmac.new(
        secret,
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return f"{payload}.{signature}"


# --------------------------------------------------
# DECODE AND VERIFY PAGINATION TOKEN
# --------------------------------------------------

def decode_next_token(token):
    if token is None or token == "":
        return None

    if not isinstance(token, str) or len(token) > 4096:
        raise ValueError("Invalid pagination token")

    try:
        payload, received_signature = token.rsplit(".", 1)

        if not payload or not received_signature:
            raise ValueError("Invalid pagination token")

        # A Secrets Manager failure is deliberately NOT caught here.
        # It should reach the main handler and be logged as an application
        # error, rather than being misreported as a bad client token.
        secret = get_pagination_secret().encode("utf-8")

        expected_signature = hmac.new(
            secret,
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(
            received_signature,
            expected_signature,
        ):
            raise ValueError("Invalid pagination token")

        padded_payload = payload.encode("ascii")
        decoded_bytes = base64.b64decode(
            padded_payload,
            altchars=b"-_",
            validate=True,
        )
        decoded = decoded_bytes.decode("utf-8")
        key = json.loads(decoded)

        if not isinstance(key, dict):
            raise ValueError("Invalid pagination token")

        if not isinstance(key.get("owner"), str):
            raise ValueError("Invalid pagination token")

        if not isinstance(key.get("createdAt"), str):
            raise ValueError("Invalid pagination token")

        if not isinstance(key.get("taskId"), str):
            raise ValueError("Invalid pagination token")

        return key

    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
        raise ValueError("Invalid pagination token")


# --------------------------------------------------
# MAIN LAMBDA HANDLER
# --------------------------------------------------

def lambda_handler(event, context):
    method = (
        event.get("httpMethod")
        or event.get("requestContext", {})
        .get("http", {})
        .get("method", "")
    )

    try:
        # ------------------------------------------
        # VERIFY AUTHENTICATED USER
        # ------------------------------------------

        user_id = get_authenticated_user(event)

        if not user_id:
            return response(
                401,
                {"error": "Unauthorized"},
                event,
                context,
                event_name="authentication_failed",
                outcome="denied",
            )

        # ------------------------------------------
        # CREATE TASK
        # POST /tasks
        # ------------------------------------------

        if method == "POST":
            body = parse_body(event)
            task_name = validate_task_name(body.get("taskName"))

            task = {
                "taskId": str(uuid.uuid4()),
                "taskName": task_name,
                "status": "PENDING",
                "owner": user_id,
                "createdAt": datetime.now(timezone.utc).isoformat(),
            }

            table.put_item(Item=task)

            return response(
                201,
                {
                    "message": "Task created successfully",
                    "task": task,
                },
                event,
                context,
                event_name="task_created",
                taskId=task["taskId"],
            )

        # ------------------------------------------
        # READ TASKS
        # GET /tasks
        # GET /tasks?taskId=...
        # ------------------------------------------

        elif method == "GET":
            params = event.get("queryStringParameters") or {}

            # Retrieve one task by ID.
            if "taskId" in params:
                task_id = validate_task_id(params.get("taskId"))

                result = table.get_item(
                    Key={"taskId": task_id}
                )
                task = result.get("Item")

                if not task or task.get("owner") != user_id:
                    return response(
                        404,
                        {"error": "Task not found"},
                        event,
                        context,
                        event_name="task_not_found_or_not_owned",
                        outcome="denied",
                    )

                return response(
                    200,
                    {"task": task},
                    event,
                    context,
                    event_name="task_retrieved",
                )

            # Retrieve the authenticated user's tasks using pagination.
            page_size = 50

            try:
                requested_limit = int(
                    params.get("limit", page_size)
                )
            except (ValueError, TypeError):
                return response(
                    400,
                    {"error": "Invalid limit"},
                    event,
                    context,
                    event_name="request_validation_failed",
                )

            if requested_limit < 1 or requested_limit > 50:
                return response(
                    400,
                    {"error": "Limit must be between 1 and 50"},
                    event,
                    context,
                    event_name="request_validation_failed",
                )

            next_token = params.get("nextToken")
            exclusive_start_key = decode_next_token(next_token)

            query_params = {
                "IndexName": "OwnerIndex",
                "KeyConditionExpression": Key("owner").eq(user_id),
                "ScanIndexForward": False,
                "Limit": requested_limit,
            }

            if exclusive_start_key:
                if exclusive_start_key.get("owner") != user_id:
                    return response(
                        400,
                        {"error": "Invalid pagination token"},
                        event,
                        context,
                        event_name="pagination_owner_mismatch",
                        outcome="denied",
                    )

                query_params["ExclusiveStartKey"] = exclusive_start_key

            result = table.query(**query_params)
            tasks = result.get("Items", [])

            next_page_token = encode_next_token(
                result.get("LastEvaluatedKey")
            )

            return response(
                200,
                {
                    "message": "Tasks retrieved successfully",
                    "count": len(tasks),
                    "tasks": tasks,
                    "nextToken": next_page_token,
                },
                event,
                context,
                event_name="tasks_listed",
                taskCount=len(tasks),
            )

        # ------------------------------------------
        # UPDATE TASK
        # PUT /tasks
        # ------------------------------------------

        elif method == "PUT":
            body = parse_body(event)

            if "taskId" not in body:
                return response(
                    400,
                    {"error": "taskId is required"},
                    event,
                    context,
                    event_name="request_validation_failed",
                )

            task_id = validate_task_id(body.get("taskId"))
            new_status = body.get("status")

            allowed_statuses = [
                "PENDING",
                "IN_PROGRESS",
                "COMPLETED",
            ]

            if not isinstance(new_status, str):
                return response(
                    400,
                    {
                        "error": "status must be a string",
                        "allowedStatuses": allowed_statuses,
                    },
                    event,
                    context,
                    event_name="request_validation_failed",
                )

            if new_status not in allowed_statuses:
                return response(
                    400,
                    {
                        "error": "Invalid status",
                        "allowedStatuses": allowed_statuses,
                    },
                    event,
                    context,
                    event_name="request_validation_failed",
                )

            try:
                result = table.update_item(
                    Key={"taskId": task_id},
                    UpdateExpression=(
                        "SET #taskStatus = :status, "
                        "updatedAt = :updated"
                    ),
                    ConditionExpression=(
                        "attribute_exists(taskId) AND #owner = :owner"
                    ),
                    ExpressionAttributeNames={
                        "#taskStatus": "status",
                        "#owner": "owner",
                    },
                    ExpressionAttributeValues={
                        ":status": new_status,
                        ":updated": datetime.now(timezone.utc).isoformat(),
                        ":owner": user_id,
                    },
                    ReturnValues="ALL_NEW",
                )

            except ClientError as error:
                if (
                    error.response["Error"]["Code"]
                    == "ConditionalCheckFailedException"
                ):
                    return response(
                        404,
                        {"error": "Task not found"},
                        event,
                        context,
                        event_name="task_not_found_or_not_owned",
                        outcome="denied",
                    )
                raise

            return response(
                200,
                {
                    "message": "Task updated successfully",
                    "task": result["Attributes"],
                },
                event,
                context,
                event_name="task_updated",
                taskId=task_id,
            )

        # ------------------------------------------
        # DELETE TASK
        # DELETE /tasks?taskId=...
        # ------------------------------------------

        elif method == "DELETE":
            params = event.get("queryStringParameters") or {}

            if "taskId" not in params:
                return response(
                    400,
                    {"error": "taskId is required"},
                    event,
                    context,
                    event_name="request_validation_failed",
                )

            task_id = validate_task_id(params.get("taskId"))

            try:
                table.delete_item(
                    Key={"taskId": task_id},
                    ConditionExpression=(
                        "attribute_exists(taskId) AND #owner = :owner"
                    ),
                    ExpressionAttributeNames={
                        "#owner": "owner",
                    },
                    ExpressionAttributeValues={
                        ":owner": user_id,
                    },
                )

            except ClientError as error:
                if (
                    error.response["Error"]["Code"]
                    == "ConditionalCheckFailedException"
                ):
                    return response(
                        404,
                        {"error": "Task not found"},
                        event,
                        context,
                        event_name="task_not_found_or_not_owned",
                        outcome="denied",
                    )
                raise

            return response(
                200,
                {
                    "message": "Task deleted successfully",
                    "taskId": task_id,
                },
                event,
                context,
                event_name="task_deleted",
                taskId=task_id,
            )

        # ------------------------------------------
        # UNSUPPORTED HTTP METHOD
        # ------------------------------------------

        else:
            return response(
                405,
                {"error": "Method not allowed"},
                event,
                context,
                event_name="method_not_allowed",
                outcome="rejected",
            )

    # ----------------------------------------------
    # ERROR HANDLING
    # ----------------------------------------------

    except json.JSONDecodeError:
        return response(
            400,
            {"error": "Invalid JSON request body"},
            event,
            context,
            event_name="request_validation_failed",
        )

    except ValueError as error:
        # The message is a controlled validation message, not request data.
        return response(
            400,
            {"error": str(error)},
            event,
            context,
            event_name="request_validation_failed",
        )

    except Exception:
        # Do not include request bodies, JWTs, or secret values in this log.
        logger.exception(json.dumps({
            "event": "application_error",
            "requestId": getattr(context, "aws_request_id", None),
            "method": method,
            "outcome": "error",
            "statusCode": 500,
        }))

        return {
            "statusCode": 500,
            "headers": {
                "Content-Type": "application/json"
            },
            "body": json.dumps({
                "error": "Internal server error"
            })
        }
