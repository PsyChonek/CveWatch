declare module '#auth-utils' {
  interface User {
    id: string
    name: string
    avatarUrl: string | null
    provider: string
    // Shows the admin link. The admin API checks the env list on every request.
    admin?: boolean
  }
}

export {}
