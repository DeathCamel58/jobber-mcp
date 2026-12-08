"""Additional Jobber MCP tools: properties, visits, products and services, updates,
and the identity / permission tools (``whoami``, ``check_my_permissions``).

Registered from ``tools.register_tools`` so they share its audit wrapper.
"""

import re
from collections.abc import Callable

from jobber_mcp.jobber_client import JobberClient

ADDRESS_KEYS = ("street1", "street2", "city", "province", "postalCode", "country")
_ADDRESS_ALIASES = {"postal_code": "postalCode", "zip": "postalCode", "zip_code": "postalCode"}

# Jobber's WorkItemCategoryTypeEnum values are capitalised words, unlike its other enums.
_CATEGORIES = {"product": "Product", "service": "Service", "labour": "Labour", "labor": "Labour"}

# What a Jobber UserPermission can allow, in the order we report it.
_CAPABILITIES = ("read", "list", "limitedRead", "create", "write", "delete", "manage")


def _error(message: str) -> dict:
    return {"errors": [{"message": message}]}


def _clean_address(raw: dict | None) -> dict:
    """Keep only valid address keys (accepting a few snake_case aliases)."""
    out: dict = {}
    for key, value in (raw or {}).items():
        key = _ADDRESS_ALIASES.get(key, key)
        if key in ADDRESS_KEYS and value is not None:
            out[key] = value
    return out


def _page(first: int, after: str | None) -> dict:
    variables: dict = {"first": max(1, min(first, 50))}
    if after:
        variables["after"] = after
    return variables


def _shape_permissions(nodes: list[dict]) -> list[dict]:
    """Turn Jobber's per-area booleans into ``{"area", "can", "cannot"}``."""
    shaped = []
    for node in nodes:
        if node.get("full"):
            can, cannot = ["full"], []
        else:
            can = [c for c in _CAPABILITIES if node.get(c)]
            cannot = [c for c in _CAPABILITIES if not node.get(c)]
        shaped.append({"area": node.get("name"), "can": can, "cannot": cannot})
    return shaped


def _match_areas(permissions: list[dict], area: str) -> list[dict]:
    """Permissions whose area name contains any word of ``area`` (so 'invoices' finds 'Invoice')."""
    words = [w.rstrip("s") for w in re.findall(r"[a-z]+", area.lower()) if len(w) > 2]
    return [p for p in permissions if any(w in str(p["area"]).lower() for w in words)]


def register_extra_tools(tool: Callable, jobber: JobberClient, get_token: Callable[[], str]) -> None:
    """Register the extra tools. ``tool`` is the audited registration decorator."""

    async def run(query: str, variables: dict | None = None) -> dict:
        return await jobber.execute_query(query, variables, get_token())

    # --- Identity and permissions ---

    async def fetch_me() -> tuple[dict | None, dict | None]:
        """The signed-in Jobber user with their permissions, or ``(None, error result)``."""
        query = """
        query WhoAmI {
            account { id name }
            user {
                id
                name { full }
                email { raw }
                status
                isCurrentUser
                isAccountOwner
                isAccountAdmin
                isRestricted
                permissions(first: 100) {
                    totalCount
                    nodes {
                        name
                        create
                        delete
                        full
                        limitedRead
                        list
                        manage
                        read
                        write
                    }
                }
            }
        }
        """
        result = await run(query)
        user = ((result.get("data") or {}).get("user")) if isinstance(result, dict) else None
        if not user:
            return None, result if result.get("errors") else _error("Jobber did not return your user.")
        if user.get("isCurrentUser") is not True:
            # Never report someone else's permissions as the caller's.
            return None, _error("Could not confirm which Jobber user this connection belongs to.")
        return {"account": (result["data"].get("account") or {}), "user": user}, None

    @tool()
    async def whoami() -> dict:
        """Show which Jobber user and account this connection is acting as, their role, and
        any areas where their permissions are limited.

        Everything done through this connector runs as this Jobber user and is limited to
        what that user is allowed to do in Jobber. Use check_my_permissions to dig into
        a specific area (for example when something was refused).
        """
        me, error = await fetch_me()
        if error:
            return error
        user = me["user"]

        # The preset (e.g. MANAGER, DISPATCHER) is a second lookup keyed by user id; the
        # rest is still useful without it.
        preset = None
        preset_query = """
        query MyPermissionPreset($userId: EncodedId!) {
            userPermissionPreset(userId: $userId)
        }
        """
        preset_result = await run(preset_query, {"userId": user["id"]})
        if isinstance(preset_result, dict) and not preset_result.get("errors"):
            preset = (preset_result.get("data") or {}).get("userPermissionPreset")

        permissions = _shape_permissions((user.get("permissions") or {}).get("nodes") or [])
        return {
            "account": me["account"],
            "user": {
                "id": user["id"],
                "name": (user.get("name") or {}).get("full"),
                "email": (user.get("email") or {}).get("raw"),
                "status": user.get("status"),
            },
            "role": {
                "permission_preset": preset,
                "is_account_owner": user.get("isAccountOwner"),
                "is_account_admin": user.get("isAccountAdmin"),
            },
            "areas_with_limits": [p for p in permissions if p["cannot"]],
            "total_permission_areas": len(permissions),
            "note": (
                "Jobber enforces your permissions on every request. 'cannot' lists what your "
                "user may not do in that area. Call check_my_permissions(area) for details and "
                "who can change them."
            ),
        }

    @tool()
    async def check_my_permissions(area: str | None = None) -> dict:
        """Explain what the signed-in Jobber user can and cannot do, and who can change it.

        Use this when something is refused or the user asks "why can't I do X?". Pass the
        area in plain words (for example "invoices", "quotes", "clients", "schedule");
        leave it empty to list every area. Reports exactly what Jobber says for the user's
        account, plus the account owner/admins who can change permissions.

        Args:
            area: Optional word(s) to narrow the permission areas, matched against Jobber's
                permission names.
        """
        me, error = await fetch_me()
        if error:
            return error
        user = me["user"]
        permissions = _shape_permissions((user.get("permissions") or {}).get("nodes") or [])

        matched = _match_areas(permissions, area) if area else permissions
        result: dict = {
            "user": (user.get("name") or {}).get("full"),
            "is_account_owner": user.get("isAccountOwner"),
            "is_account_admin": user.get("isAccountAdmin"),
        }
        if area and not matched:
            result["message"] = (
                f"No permission area matched {area!r}. Pick from the areas listed here "
                "and call again with one of those words."
            )
            result["available_areas"] = [p["area"] for p in permissions]
        else:
            result["permissions"] = matched

        # Who can change it. Best effort: a restricted user may not be allowed to list users.
        admins_query = """
        query AccountAdmins {
            users(first: 100, filter: {status: ACTIVATED}) {
                nodes {
                    name { full }
                    email { raw }
                    isAccountOwner
                    isAccountAdmin
                }
            }
        }
        """
        admins_result = await run(admins_query)
        nodes = ((admins_result.get("data") or {}).get("users") or {}).get("nodes") or []
        result["people_who_can_change_permissions"] = [
            {
                "name": (n.get("name") or {}).get("full"),
                "email": (n.get("email") or {}).get("raw"),
                "role": "owner" if n.get("isAccountOwner") else "admin",
            }
            for n in nodes
            if n.get("isAccountOwner") or n.get("isAccountAdmin")
        ]
        result["how_to_read"] = (
            "'can' is what this user is allowed to do in that area; 'cannot' is what Jobber "
            "will refuse. If the thing being attempted needs something in 'cannot', ask one "
            "of the people listed to adjust the user's permissions in Jobber."
        )
        return result

    # --- Properties ---

    @tool()
    async def list_properties(
        first: int = 20,
        after: str | None = None,
        search_term: str | None = None,
        client_id: str | None = None,
    ) -> dict:
        """List properties (service addresses) in Jobber.

        Args:
            first: Number of properties to return (max 50).
            after: Cursor for pagination.
            search_term: Optional text to match (address, client, etc.).
            client_id: Optional client ID to list only that client's properties.
        """
        query = """
        query ListProperties($first: Int!, $after: String, $searchTerm: String, $filter: PropertiesFilterAttributes) {
            properties(first: $first, after: $after, searchTerm: $searchTerm, filter: $filter) {
                nodes {
                    id
                    name
                    address { street1 street2 city province postalCode country }
                    client { id firstName lastName companyName }
                }
                pageInfo { hasNextPage endCursor }
                totalCount
            }
        }
        """
        variables = _page(first, after)
        if search_term:
            variables["searchTerm"] = search_term
        if client_id:
            variables["filter"] = {"clientId": client_id}
        return await run(query, variables)

    @tool()
    async def get_property(property_id: str) -> dict:
        """Get a property, with its client and its recent jobs, quotes and requests.

        Args:
            property_id: The Jobber property ID.
        """
        query = """
        query GetProperty($id: EncodedId!) {
            property(id: $id) {
                id
                name
                createdAt
                jobberWebUri
                address { street1 street2 city province postalCode country }
                client { id firstName lastName companyName }
                jobs(first: 10) { nodes { id jobNumber title jobStatus } totalCount }
                quotes(first: 10) { nodes { id quoteNumber title quoteStatus } totalCount }
                requests(first: 10) { nodes { id title requestStatus } totalCount }
            }
        }
        """
        return await run(query, {"id": property_id})

    @tool(write=True)
    async def create_property(
        client_id: str,
        street1: str,
        city: str,
        province: str,
        postal_code: str,
        country: str | None = None,
        street2: str | None = None,
        name: str | None = None,
    ) -> dict:
        """Add a property (service address) to an existing client.

        Args:
            client_id: The client the property belongs to.
            street1: Street address line 1.
            city: City.
            province: State/province.
            postal_code: ZIP/postal code.
            country: Optional country.
            street2: Optional address line 2.
            name: Optional label for the property.
        """
        query = """
        mutation CreateProperty($clientId: EncodedId!, $input: PropertyCreateInput!) {
            propertyCreate(clientId: $clientId, input: $input) {
                properties {
                    id
                    name
                    address { street1 street2 city province postalCode country }
                }
                userErrors { message path }
            }
        }
        """
        address = _clean_address(
            {"street1": street1, "street2": street2, "city": city, "province": province,
             "postalCode": postal_code, "country": country}
        )
        prop: dict = {"address": address}
        if name:
            prop["name"] = name
        return await run(query, {"clientId": client_id, "input": {"properties": [prop]}})

    @tool(write=True)
    async def update_property(
        property_id: str,
        name: str | None = None,
        street1: str | None = None,
        street2: str | None = None,
        city: str | None = None,
        province: str | None = None,
        postal_code: str | None = None,
        country: str | None = None,
    ) -> dict:
        """Update a property's name and/or address. Only the fields you pass change; the
        rest of the address is kept.

        Args:
            property_id: The property to update.
            name: New label for the property.
            street1: New street address line 1.
            street2: New address line 2.
            city: New city.
            province: New state/province.
            postal_code: New ZIP/postal code.
            country: New country.
        """
        changes = _clean_address(
            {"street1": street1, "street2": street2, "city": city, "province": province,
             "postalCode": postal_code, "country": country}
        )
        if name is None and not changes:
            return _error("Nothing to update: pass a name and/or at least one address field.")

        edit: dict = {}
        if name is not None:
            edit["name"] = name
        if changes:
            # Merge over the current address so omitted fields are not blanked.
            current_query = """
            query CurrentPropertyAddress($id: EncodedId!) {
                property(id: $id) { address { street1 street2 city province postalCode country } }
            }
            """
            current = await run(current_query, {"id": property_id})
            prop = (current.get("data") or {}).get("property") if isinstance(current, dict) else None
            if not prop:
                return current if current.get("errors") else _error("Property not found.")
            edit["address"] = {**_clean_address(prop.get("address")), **changes}

        query = """
        mutation EditProperty($propertyId: EncodedId!, $input: PropertyEditInput!) {
            propertyEdit(propertyId: $propertyId, input: $input) {
                property {
                    id
                    name
                    address { street1 street2 city province postalCode country }
                }
                userErrors { message path }
            }
        }
        """
        return await run(query, {"propertyId": property_id, "input": edit})

    # --- Visits ---

    @tool()
    async def list_visits(
        first: int = 20,
        after: str | None = None,
        status: str | None = None,
        start_after: str | None = None,
        start_before: str | None = None,
        assigned_to_user_id: str | None = None,
        job_id: str | None = None,
        newest_first: bool = False,
    ) -> dict:
        """List scheduled visits (the schedule), soonest first by default.

        Args:
            first: Number of visits to return (max 50).
            after: Cursor for pagination.
            status: Optional: ACTIVE, COMPLETED, LATE, TODAY, UNSCHEDULED or UPCOMING.
            start_after: Optional ISO 8601 datetime; only visits starting after this.
            start_before: Optional ISO 8601 datetime; only visits starting before this.
            assigned_to_user_id: Optional Jobber user ID the visit is assigned to.
            job_id: Optional job ID to list only that job's visits.
            newest_first: Sort latest start first instead of soonest first.
        """
        query = """
        query ListVisits($first: Int!, $after: String, $filter: VisitFilterAttributes, $sort: [VisitsSortInput!]) {
            visits(first: $first, after: $after, filter: $filter, sort: $sort) {
                nodes {
                    id
                    title
                    startAt
                    endAt
                    allDay
                    isComplete
                    completedAt
                    visitStatus
                    client { id firstName lastName companyName }
                    job { id jobNumber title }
                    property { id address { street1 city province } }
                    assignedUsers(first: 10) { nodes { id name { full } } }
                }
                pageInfo { hasNextPage endCursor }
                totalCount
            }
        }
        """
        variables = _page(first, after)
        filter_: dict = {}
        if status:
            filter_["status"] = status.upper()
        start_range = {}
        if start_after:
            start_range["after"] = start_after
        if start_before:
            start_range["before"] = start_before
        if start_range:
            filter_["startAt"] = start_range
        if assigned_to_user_id:
            filter_["assignedTo"] = assigned_to_user_id
        if job_id:
            filter_["jobIds"] = [job_id]
        if filter_:
            variables["filter"] = filter_
        variables["sort"] = [
            {"key": "START_AT", "direction": "DESCENDING" if newest_first else "ASCENDING"}
        ]
        return await run(query, variables)

    @tool()
    async def get_visit(visit_id: str) -> dict:
        """Get a specific visit, including instructions, assignees and line items.

        Args:
            visit_id: The Jobber visit ID.
        """
        query = """
        query GetVisit($id: EncodedId!) {
            visit(id: $id) {
                id
                title
                instructions
                startAt
                endAt
                allDay
                duration
                isComplete
                completedAt
                completedBy
                visitStatus
                client { id firstName lastName companyName }
                job { id jobNumber title }
                property { id address { street1 street2 city province postalCode country } }
                assignedUsers(first: 20) { nodes { id name { full } } }
                lineItems(first: 50) {
                    nodes { id name description quantity unitPrice totalPrice }
                }
            }
        }
        """
        return await run(query, {"id": visit_id})

    # --- Products and services ---

    @tool()
    async def list_products_and_services(
        first: int = 20,
        after: str | None = None,
        search_term: str | None = None,
        category: str | None = None,
        show_inactive: bool = False,
    ) -> dict:
        """List the products and services catalogue (what can go on quotes and invoices).

        Args:
            first: Number of items to return (max 50).
            after: Cursor for pagination.
            search_term: Optional text to match against names.
            category: Optional: product, service or labour (any capitalisation).
            show_inactive: Include items that are hidden/inactive.
        """
        query = """
        query ListProductsAndServices($first: Int!, $after: String, $searchTerm: String, $showInactive: Boolean, $filter: ProductsFilterInput) {
            products(first: $first, after: $after, searchTerm: $searchTerm, showInactive: $showInactive, filter: $filter) {
                nodes {
                    id
                    name
                    description
                    category
                    defaultUnitCost
                    taxable
                    visible
                    durationMinutes
                }
                pageInfo { hasNextPage endCursor }
                totalCount
            }
        }
        """
        variables = _page(first, after)
        if search_term:
            variables["searchTerm"] = search_term
        if show_inactive:
            variables["showInactive"] = True
        if category:
            mapped = _CATEGORIES.get(category.strip().lower())
            if mapped is None:
                return _error("category must be one of: product, service, labour.")
            variables["filter"] = {"category": [mapped]}
        return await run(query, variables)

    # --- Updates ---

    @tool(write=True)
    async def update_client(
        client_id: str,
        first_name: str | None = None,
        last_name: str | None = None,
        company_name: str | None = None,
        add_email: str | None = None,
        add_phone: str | None = None,
        new_contact_is_primary: bool = False,
        add_tags: list[str] | None = None,
        remove_tags: list[str] | None = None,
        billing_address: dict | None = None,
    ) -> dict:
        """Update a client. Only the fields you pass change.

        To edit or remove an existing email/phone, use execute_graphql with
        emailsToEdit/emailsToDelete (they need the email's ID).

        Args:
            client_id: The client to update.
            first_name: New first name.
            last_name: New last name.
            company_name: New company name.
            add_email: An email address to add.
            add_phone: A phone number to add.
            new_contact_is_primary: Make the added email/phone the primary one.
            add_tags: Tags to add.
            remove_tags: Tags to remove.
            billing_address: Address fields to change (street1, street2, city, province,
                postalCode, country); fields you omit are kept.
        """
        edit: dict = {}
        if first_name is not None:
            edit["firstName"] = first_name
        if last_name is not None:
            edit["lastName"] = last_name
        if company_name is not None:
            edit["companyName"] = company_name
        if add_email:
            edit["emailsToAdd"] = [{"address": add_email, "primary": new_contact_is_primary}]
        if add_phone:
            edit["phonesToAdd"] = [{"number": add_phone, "primary": new_contact_is_primary}]
        if add_tags:
            edit["tagsToAdd"] = add_tags
        if remove_tags:
            edit["tagsToDelete"] = remove_tags
        changes = _clean_address(billing_address)
        if changes:
            current_query = """
            query CurrentBillingAddress($id: EncodedId!) {
                client(id: $id) { billingAddress { street1 street2 city province postalCode country } }
            }
            """
            current = await run(current_query, {"id": client_id})
            client = (current.get("data") or {}).get("client") if isinstance(current, dict) else None
            if not client:
                return current if current.get("errors") else _error("Client not found.")
            edit["billingAddress"] = {**_clean_address(client.get("billingAddress")), **changes}
        if not edit:
            return _error("Nothing to update: pass at least one field to change.")

        query = """
        mutation EditClient($clientId: EncodedId!, $input: ClientEditInput!) {
            clientEdit(clientId: $clientId, input: $input) {
                client {
                    id
                    firstName
                    lastName
                    companyName
                    emails { address primary }
                    phones { number primary }
                    billingAddress { street1 street2 city province postalCode country }
                }
                userErrors { message path }
            }
        }
        """
        return await run(query, {"clientId": client_id, "input": edit})

    @tool(write=True)
    async def update_quote(
        quote_id: str,
        title: str | None = None,
        message: str | None = None,
    ) -> dict:
        """Update a quote's title and/or message. To change line items or totals use
        execute_graphql (quoteEditLineItems, quoteEditTotals).

        Args:
            quote_id: The quote to update.
            title: New title.
            message: New message shown to the client.
        """
        attributes: dict = {}
        if title is not None:
            attributes["title"] = title
        if message is not None:
            attributes["message"] = message
        if not attributes:
            return _error("Nothing to update: pass a title and/or message.")

        query = """
        mutation EditQuote($quoteId: EncodedId!, $attributes: QuoteEditAttributes!) {
            quoteEdit(quoteId: $quoteId, attributes: $attributes) {
                quote {
                    id
                    quoteNumber
                    title
                    message
                    quoteStatus
                    amounts { total }
                }
                userErrors { message path }
            }
        }
        """
        return await run(query, {"quoteId": quote_id, "attributes": attributes})

    @tool(write=True)
    async def create_request(
        client_id: str,
        title: str | None = None,
        property_id: str | None = None,
        source: str = "INTERNAL",
    ) -> dict:
        """Create a service request for an existing client.

        Args:
            client_id: The client the request is for.
            title: Optional title.
            property_id: Optional property (service address) the request is for.
            source: INTERNAL (default, created by your team), EXTERNAL or SOCIAL_MEDIA.
        """
        query = """
        mutation CreateRequest($input: RequestCreateInput!) {
            requestCreate(input: $input) {
                request {
                    id
                    title
                    requestStatus
                    createdAt
                    client { id firstName lastName }
                    property { id }
                }
                userErrors { message path }
            }
        }
        """
        request_input: dict = {"clientId": client_id, "source": source.upper()}
        if title:
            request_input["title"] = title
        if property_id:
            request_input["propertyId"] = property_id
        return await run(query, {"input": request_input})

    @tool(write=True)
    async def update_request(
        request_id: str,
        title: str | None = None,
        property_id: str | None = None,
    ) -> dict:
        """Update a service request's title and/or property.

        Args:
            request_id: The request to update.
            title: New title.
            property_id: Move the request to this property.
        """
        edit: dict = {}
        if title is not None:
            edit["title"] = title
        if property_id is not None:
            edit["propertyId"] = property_id
        if not edit:
            return _error("Nothing to update: pass a title and/or property_id.")

        query = """
        mutation EditRequest($requestId: EncodedId!, $input: RequestEditInput!) {
            requestEdit(requestId: $requestId, input: $input) {
                request {
                    id
                    title
                    requestStatus
                    property { id }
                }
                userErrors { message path }
            }
        }
        """
        return await run(query, {"requestId": request_id, "input": edit})
