-- Let people save their display name and avatar from the settings page.
create policy "update profiles" on public.profiles
  for update using (true);
