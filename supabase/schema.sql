CREATE TABLE users (
  id uuid REFERENCES auth.users NOT NULL PRIMARY KEY,
  email text UNIQUE,
  role text DEFAULT 'citizen'
);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow citizens to view their own user data." ON users
  FOR SELECT USING (auth.uid() = id);

CREATE POLICY "Allow individual users to update their own data." ON users
  FOR UPDATE USING (auth.uid() = id);

CREATE TABLE departments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  keywords text[]
);

ALTER TABLE departments ENABLE ROW LEVEL SECURITY;

-- Admins can view and update all departments
CREATE POLICY "Admins can view all departments." ON departments
  FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM users WHERE users.id = auth.uid() AND users.role = 'admin'));

CREATE POLICY "Admins can update departments." ON departments
  FOR UPDATE TO authenticated USING (EXISTS (SELECT 1 FROM users WHERE users.id = auth.uid() AND users.role = 'admin'));

-- Admins can insert new departments
CREATE POLICY "Admins can insert departments." ON departments
  FOR INSERT TO authenticated WITH CHECK (EXISTS (SELECT 1 FROM users WHERE users.id = auth.uid() AND users.role = 'admin'));

CREATE TABLE reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES auth.users(id) NOT NULL,
  description text,
  category text,
  image_url text,
  location_lat numeric,
  location_lng numeric,
  urgency text,
  status text DEFAULT 'Pending',
  created_at timestamp WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
  updated_at timestamp WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

ALTER TABLE reports ENABLE ROW LEVEL SECURITY;

-- Citizens can insert their own reports
CREATE POLICY "Citizens can insert their own reports." ON reports
  FOR INSERT TO authenticated WITH CHECK (auth.uid() = user_id);

-- Citizens can view their own reports
CREATE POLICY "Citizens can view their own reports." ON reports
  FOR SELECT TO authenticated USING (auth.uid() = user_id);

-- Admins can view all reports
CREATE POLICY "Admins can view all reports." ON reports
  FOR SELECT TO authenticated USING (EXISTS (SELECT 1 FROM users WHERE users.id = auth.uid() AND users.role = 'admin'));

-- Admins can update all reports
CREATE POLICY "Admins can update all reports." ON reports
  FOR UPDATE TO authenticated USING (EXISTS (SELECT 1 FROM users WHERE users.id = auth.uid() AND users.role = 'admin'));

-- Set up storage for report images
INSERT INTO storage.buckets (id, name, public)
VALUES ('report-images', 'report-images', true)
ON CONFLICT (id) DO NOTHING;

-- Policy for report-images bucket
CREATE POLICY "Allow authenticated users to upload report images" ON storage.objects
FOR INSERT WITH CHECK (bucket_id = 'report-images' AND auth.role() = 'authenticated');

CREATE POLICY "Allow authenticated users to read report images" ON storage.objects
FOR SELECT USING (bucket_id = 'report-images');

CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO public.users (id, email, role)
  VALUES (NEW.id, NEW.email, 'citizen');
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE PROCEDURE public.handle_new_user();
