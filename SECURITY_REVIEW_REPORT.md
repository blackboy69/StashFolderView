# Stash Plugin Security Review Report

## 1. Hardcoded Secret Key (Session Hijacking / Authentication Bypass)
* **Severity:** Critical
* **Vulnerability Type:** Hardcoded Secret / Insecure Session Management
* **Location:** `app.py`
  * Line 17: `app.secret_key = 'stash-folder-view'`
* **Description:** The Flask application uses a statically hardcoded secret key (`'stash-folder-view'`) to sign its session cookies. Furthermore, the `check_login()` function stores a static hash of the username and password in the session. Because the secret key is public and hardcoded, an attacker can trivially forge a valid Flask session cookie to bypass authentication completely.
* **Impact:** An attacker can forge a session cookie to gain unauthorized administrative access to the plugin, completely bypassing the login mechanism.
* **Remediation:** Remove the hardcoded secret key. Generate a strong, random secret key at runtime or load it from an environment variable.
  ```python
  import os
  app.secret_key = os.environ.get('SECRET_KEY', os.urandom(24))
  ```

## 2. SQL Injection via GraphQL `querySQL`
* **Severity:** Critical
* **Vulnerability Type:** SQL Injection
* **Location:** `utils/stash_query.py`
  * `find_subdirectory_by_id`, `find_file_id_by_folder_id`, `find_file_num_by_folder_id`, `find_image_id_or_scene_id_by_file_id`
* **Description:** The application constructs raw SQL queries using Python string formatting (e.g., `f"SELECT ... WHERE parent_folder_id = {folder_id};"`) and sends them to the Stash GraphQL `querySQL` mutation. The `folder_id` parameter is directly derived from user input (`request.args.get('id')` in `app.py`).
* **Impact:** An unauthenticated or authenticated attacker can inject malicious SQL commands, allowing them to read, modify, or delete any data within the Stash database.
* **Remediation:** Refactor the codebase to avoid using `querySQL` with raw string interpolation. Instead, use standard Stash GraphQL queries and filters (e.g., `findScenes`, `findImages`) or ensure that any user-supplied input is strictly validated/sanitized (e.g., enforcing that `folder_id` is an integer) before including it in a SQL query.

## 3. GraphQL Injection
* **Severity:** High
* **Vulnerability Type:** GraphQL Injection
* **Location:** `app.py`
  * `update_file_like_status` function
* **Description:** In the `/update_file_like_status` route, user-supplied JSON inputs (`file_id` and `rating`) are directly concatenated into a GraphQL mutation string without sanitization: `"query": "mutation { sceneUpdate(input: {id: " + file_id + ", rating100: " + rating + "}){rating100}}"`.
* **Impact:** An attacker could craft a payload in `file_id` or `rating` to break out of the intended GraphQL query structure and execute arbitrary, unauthorized GraphQL mutations (such as deleting scenes or modifying administrative settings in Stash).
* **Remediation:** Pass variables safely using GraphQL's native variables functionality, rather than string concatenation.
  ```python
  payload = {
      "query": "mutation sceneUpdate($id: ID!, $rating: Int) { sceneUpdate(input: {id: $id, rating100: $rating}) { rating100 } }",
      "variables": {
          "id": file_id,
          "rating": int(rating)
      }
  }
  ```

## 4. Debug Mode Enabled in Production (Arbitrary Code Execution)
* **Severity:** High
* **Vulnerability Type:** Information Exposure / Remote Code Execution (RCE)
* **Location:** `app.py`
  * Line 42: `app.debug = True`
  * Line 310: `app.debug = True` (commented out, but explicitly set earlier)
* **Description:** The Flask application is hardcoded to run in debug mode. Werkzeug's interactive debugger is meant only for local development. If exposed to the network, an attacker can access the interactive `/console` debugger.
* **Impact:** If the PIN is bypassed or disabled, the interactive debugger allows arbitrary Python code execution on the host server. Even without RCE, debug mode leaks sensitive stack traces and internal variables upon encountering an error.
* **Remediation:** Ensure `app.debug` is strictly set to `False` in production. Control this via environment variables instead of hardcoding.
  ```python
  app.debug = os.environ.get('FLASK_DEBUG', 'False').lower() in ['true', '1', 't']
  ```

## 5. Path Traversal & SSRF
* **Severity:** Medium
* **Vulnerability Type:** Path Traversal / Server-Side Request Forgery
* **Location:** `app.py`
  * `get_image`, `get_big_image`, `get_scene`
* **Description:** User input (`image_id`, `scene_id`) is taken from the URL path and appended directly to the Stash `base_url` to perform a back-end `requests.get()` call: `full_url = base_url + f"image/{image_id}/thumbnail"`.
* **Impact:** An attacker might supply path traversal sequences (e.g., `../../../`) in the `image_id` parameter to manipulate the request path. While it is restricted to the Stash API host, it could allow an attacker to bypass intended API restrictions or access unintended endpoints on the Stash server via the plugin's network context.
* **Remediation:** Validate that `image_id` and `scene_id` strictly conform to the expected format (e.g., alphanumeric strings or integers) and do not contain path separators like `/` or `..` before appending them to the backend URL.
