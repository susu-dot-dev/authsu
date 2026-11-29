-- Agent profile: the client-facing presentation of an agent, as the text of a
-- JSON object (docs/agents_design.md).
--
-- It mirrors users.profile: TEXT, never NULL, '{}' when nothing is set, with the
-- same backstop CHECKs (text, valid JSON, at most 1024 characters). Which
-- members it may hold, and their values, are Go's to decide (input.AgentProfile)
-- and grow with the code, so the database does not look inside it. Existing
-- agents get '{}'.
ALTER TABLE agents ADD COLUMN profile TEXT NOT NULL DEFAULT '{}'
    CHECK (typeof(profile) = 'text' AND json_valid(profile) AND length(profile) <= 1024);
