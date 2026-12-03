import { getSupabaseSetupError, supabase } from "../lib/supabase.js";

function requireSupabase() {
  if (!supabase) throw getSupabaseSetupError();
  return supabase;
}

export async function signIn(email, password) {
  const client = requireSupabase();
  const { data, error } = await client.auth.signInWithPassword({
    email: email.trim(),
    password,
  });
  if (error) throw error;
  return data;
}

export async function registerFarmer({ name, email, password, farmName }) {
  const client = requireSupabase();
  const { data, error } = await client.auth.signUp({
    email: email.trim(),
    password,
    options: {
      data: {
        full_name: name.trim(),
        farm_name: farmName.trim(),
      },
    },
  });
  if (error) throw error;
  return data;
}

export async function signOut() {
  const client = requireSupabase();
  const { error } = await client.auth.signOut();
  if (error) throw error;
}
