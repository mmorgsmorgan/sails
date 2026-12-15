CREATE TABLE rails_worker (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), updated_at timestamptz NOT NULL);
CREATE TABLE rails_alerts (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, action text NOT NULL,
 window_start timestamptz NOT NULL, observations integer NOT NULL, UNIQUE(action,window_start)
);
