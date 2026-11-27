export const API_MODE = import.meta.env.VITE_API_MODE === 'mock' ? 'mock' : 'real';
export const IS_MOCK = API_MODE === 'mock';
