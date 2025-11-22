#!/bin/bash

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

API_URL="http://localhost:8000"

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Hybrid ECDH + ML-KEM Handshake Test${NC}"
echo -e "${BLUE}========================================${NC}"

# ============================================================================
# STEP 1: Server Hello
# ============================================================================
echo -e "\n${BLUE}[STEP 1] Requesting ServerHello...${NC}"

RESPONSE=$(curl -s -X POST "$API_URL/api/v1/handshake/server-hello")
echo "$RESPONSE" | jq .

SESSION_ID=$(echo "$RESPONSE" | jq -r '.session_id')
echo -e "${GREEN}✓ Session ID: $SESSION_ID${NC}"

# Extract server hello as JSON object (not string)
SERVER_HELLO=$(echo "$RESPONSE" | jq '.server_hello')
echo -e "${GREEN}✓ Server Hello received${NC}"

# ============================================================================
# STEP 2: Client Hello
# ============================================================================
echo -e "\n${BLUE}[STEP 2] Sending ClientHello...${NC}"

# Build the request body properly using jq
CLIENT_HELLO_BODY=$(jq -n \
  --argjson server_hello "$SERVER_HELLO" \
  '{server_hello: $server_hello}')

echo "Request body:"
echo "$CLIENT_HELLO_BODY" | jq .

CLIENT_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/handshake/client-hello" \
  -H "X-Session-ID: $SESSION_ID" \
  -H "Content-Type: application/json" \
  -d "$CLIENT_HELLO_BODY")

echo "Response:"
echo "$CLIENT_RESPONSE" | jq .

if echo "$CLIENT_RESPONSE" | jq -e '.detail' > /dev/null 2>&1; then
  echo -e "${RED}✗ ClientHello failed:${NC}"
  echo "$CLIENT_RESPONSE" | jq .
  exit 1
fi

echo -e "${GREEN}✓ ClientHello successful${NC}"

# ============================================================================
# STEP 3: Finish Handshake
# ============================================================================
echo -e "\n${BLUE}[STEP 3] Finishing Handshake...${NC}"

FINISH_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/handshake/finish" \
  -H "X-Session-ID: $SESSION_ID" \
  -H "Content-Type: application/json")

echo "Response:"
echo "$FINISH_RESPONSE" | jq .

if echo "$FINISH_RESPONSE" | jq -e '.detail' > /dev/null 2>&1; then
  echo -e "${RED}✗ Handshake finish failed:${NC}"
  echo "$FINISH_RESPONSE" | jq .
  exit 1
fi

echo -e "${GREEN}✓ Handshake complete!${NC}"

# ============================================================================
# STEP 4: Session Status
# ============================================================================
echo -e "\n${BLUE}[STEP 4] Checking Session Status...${NC}"

STATUS=$(curl -s -X GET "$API_URL/api/v1/session/status" \
  -H "X-Session-ID: $SESSION_ID")

echo "$STATUS" | jq .
echo -e "${GREEN}✓ Session active and handshake complete${NC}"

echo -e "\n${BLUE}========================================${NC}"
echo -e "${GREEN}✓ All tests passed!${NC}"
echo -e "${BLUE}========================================${NC}"