-- Answer CLUB respondent submissions.
-- This records answers only; it does not create or credit rewards.
CREATE TABLE IF NOT EXISTS club_question_set_responses (
  id TEXT PRIMARY KEY,
  question_set_id TEXT NOT NULL REFERENCES club_question_sets(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  answers_json TEXT NOT NULL CHECK (json_valid(answers_json)),
  review_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (review_status IN ('pending','approved','rejected')),
  submitted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  reviewed_at TEXT,
  reviewed_by TEXT,
  UNIQUE (question_set_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_club_question_set_responses_review
  ON club_question_set_responses(review_status, submitted_at);

CREATE INDEX IF NOT EXISTS idx_club_question_set_responses_user
  ON club_question_set_responses(user_id, submitted_at DESC);
