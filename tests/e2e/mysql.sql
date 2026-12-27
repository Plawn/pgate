CREATE DATABASE demo;
CREATE TABLE demo.sample (id INT PRIMARY KEY);
CREATE USER 'demo_ro'@'%' IDENTIFIED WITH caching_sha2_password BY 'test-only' REQUIRE SSL;
GRANT SELECT ON demo.* TO 'demo_ro'@'%';
