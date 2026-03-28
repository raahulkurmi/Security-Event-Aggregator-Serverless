#!/bin/bash

API_URL="https://dpowfj7ygg.execute-api.us-east-1.amazonaws.com/dev/events"
API_KEY="sec-agg-secret-2024"

echo "--- Test 1: No API key (should return 403) ---"
curl -s -X POST $API_URL \
  -H "Content-Type: application/json" \
  -d '{"source":"auth-service","severity":"critical","detail":{"message":"test"}}'
echo ""

echo "--- Test 2: Critical event (should return 200 + email) ---"
curl -s -X POST $API_URL \
  -H "Content-Type: application/json" \
  -H "x-api-key: $API_KEY" \
  -d '{"source":"auth-service","severity":"critical","detail":{"message":"Brute force detected","ip":"1.2.3.4"}}'
echo ""

echo "--- Test 3: Low event (should return 200 + S3 report) ---"
curl -s -X POST $API_URL \
  -H "Content-Type: application/json" \
  -H "x-api-key: $API_KEY" \
  -d '{"source":"api-gateway","severity":"low","detail":{"message":"Rate limit warning","endpoint":"/users"}}'
echo ""

echo "--- Test 4: Missing field (should return 400) ---"
curl -s -X POST $API_URL \
  -H "Content-Type: application/json" \
  -H "x-api-key: $API_KEY" \
  -d '{"source":"auth-service","severity":"critical"}'
echo ""

echo "--- Test 5: Invalid IP (should return 400) ---"
curl -s -X POST $API_URL \
  -H "Content-Type: application/json" \
  -H "x-api-key: $API_KEY" \
  -d '{"source":"auth-service","severity":"critical","detail":{"message":"test","ip":"999.999.999.999"}}'
echo ""

echo "--- Test 6: Invalid severity (should return 400) ---"
curl -s -X POST $API_URL \
  -H "Content-Type: application/json" \
  -H "x-api-key: $API_KEY" \
  -d '{"source":"auth-service","severity":"urgent","detail":{"message":"test"}}'
echo ""
