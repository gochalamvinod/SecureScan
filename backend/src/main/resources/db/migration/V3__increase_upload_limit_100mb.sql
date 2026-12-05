UPDATE system_settings
SET max_file_size_bytes = 104857600,
    updated_at = now()
WHERE id = 'DEFAULT' AND max_file_size_bytes = 10485760;
