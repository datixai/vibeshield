# Supabase: keys and Row Level Security

Supabase is the most common source of critical findings in vibe-coded apps, because the client talks to the database directly and the only thing standing between a visitor and every row is Row Level Security (RLS). Get RLS wrong and the public anon key reads and writes everyone's data.

## The two keys

- **anon key**: meant to be public, safe in the browser. It is a JWT with `"role": "anon"`. It is only safe when RLS is on with correct policies.
- **service_role key**: a JWT with `"role": "service_role"`. It bypasses RLS and can read and write everything. It must never appear in client code, a repo, or a shipped bundle. If it leaks, rotate it in the dashboard immediately. A `service_role` key in the codebase is always CRITICAL.

VibeShield tells them apart by decoding the key's JWT payload, so the verdict is accurate rather than a guess.

## The common RLS mistakes and their fixes

1. **RLS left off.** A table with no RLS is fully open to the anon key.
   ```sql
   alter table public.profiles enable row level security;
   ```
2. **A policy that matches every row.** `using (true)` does nothing.
   ```sql
   -- wrong: create policy "all" on profiles for select using (true);
   create policy "own rows" on public.profiles
     for select using (auth.uid() = user_id);
   ```
3. **Read scoped but write open.** Add a `with check` on insert and update.
   ```sql
   create policy "insert own" on public.profiles
     for insert with check (auth.uid() = user_id);
   create policy "update own" on public.profiles
     for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
   ```
4. **RLS on, but no policies.** With RLS on and zero policies the table denies all, which is safe but breaks the app; add owner-scoped policies rather than turning RLS off.
5. **`anon` granted alongside `authenticated`.** Grant row access to `authenticated` only unless a table is truly public-read.
6. **Service role used from the client "to make it work".** Never. Move that call to a server route.
7. **Storage buckets public by default.** Set buckets private and add storage policies that check the owner.
8. **Foreign tables and views without their own RLS.** Views can leak past a base table's RLS; secure every exposed object.
9. **`security definer` functions that skip RLS.** Audit any function that runs as the definer.
10. **Trusting a client-sent `user_id`.** Always use `auth.uid()` in the policy, never a column the client fills in.

## Minimum safe baseline

```sql
alter table public.<table> enable row level security;
create policy "select own" on public.<table> for select using (auth.uid() = user_id);
create policy "insert own" on public.<table> for insert with check (auth.uid() = user_id);
create policy "update own" on public.<table> for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "delete own" on public.<table> for delete using (auth.uid() = user_id);
```

Test it: with only the anon key, try to read another user's row. It should return nothing.
