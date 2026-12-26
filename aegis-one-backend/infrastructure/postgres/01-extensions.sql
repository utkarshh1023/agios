-- Run in the application database by a superuser.
CREATE EXTENSION IF NOT EXISTS citext;   -- case-insensitive email addresses
CREATE EXTENSION IF NOT EXISTS pg_trgm;  -- text search without Elasticsearch
CREATE EXTENSION IF NOT EXISTS vector;   -- pgvector, for the AI analyst's retrieval
