-- Vulnerable PR fixture: RLS disabled + permissive USING(true) + DROP COLUMN

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id),
  amount_cents integer NOT NULL,
  secret_note text NOT NULL
);

CREATE TABLE public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id),
  email text NOT NULL
);

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Public read profiles"
ON public.profiles
FOR SELECT
USING (true);

ALTER TABLE public.profiles DROP COLUMN IF EXISTS legacy_tag;
