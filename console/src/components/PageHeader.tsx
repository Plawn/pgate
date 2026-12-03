import type { JSX } from "solid-js";

interface PageHeaderProps {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: JSX.Element;
}

export default function PageHeader(props: PageHeaderProps) {
  return (
    <header class="page-header">
      <div class="min-w-0">
        {props.eyebrow && <div class="page-eyebrow">{props.eyebrow}</div>}
        <h1 class="page-title">{props.title}</h1>
        {props.description && <p class="page-description">{props.description}</p>}
      </div>
      {props.actions && <div class="shrink-0">{props.actions}</div>}
    </header>
  );
}
