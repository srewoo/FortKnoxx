"""Authentication and authorisation.

``api_auth``      who is calling (tokens, session cookie)
``principal``     the caller: tenant, role, repositories, scopes
``permissions``   role -> permission matrix and agent-token limits
``route_policy``  permission needed by every route (default deny)
``authorize``     the dependency that enforces all of it
"""
