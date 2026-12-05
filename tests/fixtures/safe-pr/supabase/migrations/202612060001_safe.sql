-- Safe PR fixture: Proper RLS with (SELECT auth.uid()) = user_id + safe index + security_invoker view

CREATE TABLE public.todos (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id),
  title text NOT NULL
);

ALTER TABLE public.todos ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users manage own todos"
ON public.todos
FOR ALL
TO authenticated
USING ((SELECT auth.uid()) = user_id)
WITH CHECK ((SELECT auth.uid()) = user_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_todos_user_id ON public.todos (user_id);

CREATE OR REPLACE VIEW public.my_todos
WITH (security_invoker = true) AS
SELECT id, title FROM public.todos;
