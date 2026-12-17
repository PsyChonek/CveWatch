// Form controls sit on the white card fill, not the grey page fill (`bg-default`), so a
// field reads as a place to type rather than an outline drawn on the page.
const field = 'text-highlighted bg-elevated shadow-xs ring ring-inset ring-accented hover:ring-ink-400 dark:hover:ring-ink-500 disabled:bg-muted'

export default defineAppConfig({
  ui: {
    colors: {
      primary: 'signal',
      neutral: 'ink',
      success: 'green',
      warning: 'amber',
      error: 'red',
    },
    button: {
      slots: {
        base: 'font-medium',
      },
      compoundVariants: [
        {
          color: 'neutral',
          variant: 'outline',
          class: 'bg-elevated shadow-xs hover:bg-muted active:bg-muted disabled:bg-elevated aria-disabled:bg-elevated',
        },
      ],
    },
    input: { variants: { variant: { outline: field } } },
    inputMenu: { variants: { variant: { outline: field } } },
    inputNumber: { variants: { variant: { outline: field } } },
    textarea: { variants: { variant: { outline: field } } },
    select: { variants: { variant: { outline: field } } },
    selectMenu: { variants: { variant: { outline: field } } },
  },
})
