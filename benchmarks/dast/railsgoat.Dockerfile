# RailsGoat for the benchmark network. Its own Dockerfile forces amd64 emulation.
# Build context: benchmarks/datasets/railsgoat
FROM ruby:3.4.1
RUN apt-get update -qq && apt-get install -y --no-install-recommends build-essential libpq-dev default-libmysqlclient-dev nodejs
WORKDIR /myapp
COPY Gemfile Gemfile.lock ./
RUN bundle install --jobs 3
COPY . .
RUN bundle exec rails db:setup
